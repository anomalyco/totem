//! `wrath-protocol`: Schema-first public client-server API contract and OpenAPI 3.1 generator.
//!
//! All domain types are imported directly from `wrath-core` (single source of truth;
//! zero hand-duplicated mirror DTOs). Web, Mobile, CLI, TUI, MCP, and third-party
//! clients generate typed SDKs from [`openapi_spec()`] and `docs/openapi/v1.json`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{IntoParams, Modify, OpenApi, ToSchema};
use uuid::Uuid;

pub mod answer;
pub mod color;
pub use color::{parse_color_str, rgb_to_hs, ParsedColor};
pub mod deadlines;
pub mod integration_admin;
pub use integration_admin::*;
pub mod error_logs;
pub use error_logs::*;
pub mod readings;

/// The same portable field definitions and catalog as the standalone traits crate.
pub mod traits {
    mod fields {
        include!("../../wrath-traits/src/fields.rs");
    }
    pub use fields::*;
    mod catalog {
        include!("../../wrath-traits/src/catalog.rs");
    }
    pub use catalog::*;
}
pub mod safety;
pub mod rooms;
pub mod statistics;
pub use statistics::*;
pub use rooms::*;

// Re-export core primitives directly so consumers use one canonical vocabulary.
pub use wrath_core::{
    AdapterHealth, AdapterManifest, AdapterStatus, BusAction, BusId, Causality, CorrelationId,
    DeliveryClass, EgressRule, Event, EventId, EventKind, Grant, GrantApprovalPayload,
    GrantAskPayload, GrantConstraints, GrantEffect, GrantEpoch, GrantTarget, Origin, Path,
    PathGlob, PrincipalId, PrincipalKind, Provenance, RateLimit, RejectionReason, RouteFilter,
    RouteRole, SafetyClass, SandboxCapability, Schema, SchemaName, SchemaPattern, SecretMode,
    StreamCapabilityToken, SubscriberClass, ThingId, ThingRecord,
};

/// API generation served under `/v1`.
pub const API_VERSION: &str = "v1";

/// Product name reported by `GET /v1/hub`.
pub const HUB_PRODUCT_NAME: &str = "Wrath";

/// Response returned by `GET /v1/hub` (no authentication).
///
/// Lets a client confirm it is talking to a Wrath hub, and which one, before it has a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HubInfoResponse {
    /// Always `Wrath`.
    pub name: String,
    /// Hub software version.
    pub version: String,
    /// The hub's configured identifier (for example `home`).
    pub hub_id: String,
    /// API generation (`v1`).
    pub api: String,
}

/// Integration counts reported by `GET /v1/health`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct IntegrationCounts {
    pub running: usize,
    /// Integrations that failed or are waiting to retry.
    pub failed: usize,
}

/// Response returned by `GET /v1/health` (no authentication).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HealthResponse {
    /// `ok`, or `degraded` when at least one integration has failed or is retrying.
    pub status: String,
    /// Hub software version.
    #[serde(default)]
    pub version: String,
    /// Integration counts, from the hub's integration status facts.
    #[serde(default)]
    pub integrations: IntegrationCounts,
    /// The hub's identifier. Same value as `hub_id` in `GET /v1/hub`.
    pub bus_id: BusId,
    /// Number of internal hub parts running under supervision (kept for older clients).
    pub adapters_running: usize,
}

/// Lifecycle state of one integration, as published in `integration.status@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationState {
    Starting,
    Running,
    Failed,
    Retrying,
    Stopped,
    /// A state word this API version does not know.
    #[serde(other)]
    Unknown,
}

/// One integration's status: the `integration.status@1` payload retained under
/// `/system/integrations/<id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct IntegrationStatus {
    /// Stable identifier, for example `hue`.
    pub id: String,
    /// Display name shown to people, for example `Philips Hue`.
    pub name: String,
    pub state: IntegrationState,
    /// Plain-sentence explanation, present when something needs attention.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// When the integration entered `state`, in Unix milliseconds.
    pub since_ms: i64,
    /// When the hub will try again, in Unix milliseconds (only while retrying or failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at_ms: Option<i64>,
}

/// Response returned by `GET /v1/integrations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct IntegrationsResponse {
    pub integrations: Vec<IntegrationStatus>,
    /// `true` when the hub has integrations this access token may not see, so the list is
    /// empty because of the token, not because none are set up.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
}

/// One change waiting for a person's approval, returned by `GET /v1/approvals`.
///
/// `correlation_id`, `payload_hash` and `expires_at` are exactly what
/// `POST /v1/approvals/{id}` needs, so a client can answer without having seen the live
/// `grant.ask@1` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PendingApproval {
    /// Approval id; the `{id}` of `POST /v1/approvals/{id}`.
    pub id: Uuid,
    /// The device the change targets.
    pub device_path: Path,
    /// Human name of that device.
    pub device_name: String,
    /// What the change does, in words (for example `Change lock`).
    pub action: String,
    /// Who asked for the change, in words.
    pub requested_by: String,
    /// Why approval is needed, as a plain sentence.
    pub reason: String,
    /// When the change was requested, in Unix milliseconds.
    pub created_ms: i64,
    /// When the request stops waiting, in Unix milliseconds.
    pub expires_ms: i64,
    /// The requested change in words, for example `Unlock` or `Set brightness to 40%`.
    /// Absent when the hub did not receive the request itself (then only deny is safe).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<String>,
    /// Technical details: the exact request payload waiting for approval. Present only when
    /// it was checked against `payload_hash`, so what a person reads is what they allow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub payload: Option<serde_json::Value>,
    /// Technical details: the request schema.
    pub schema: SchemaName,
    /// Technical details: the requesting principal.
    pub principal: PrincipalId,
    pub correlation_id: CorrelationId,
    pub payload_hash: String,
    pub expires_at: DateTime<Utc>,
}

/// Response returned by `GET /v1/approvals`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApprovalsResponse {
    pub approvals: Vec<PendingApproval>,
}

/// What kind of device a Thing is, derived from the schemas it emits and accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Light,
    Switch,
    Outlet,
    Lock,
    Cover,
    GarageDoor,
    Thermostat,
    Fan,
    Sensor,
    MediaPlayer,
    Camera,
    Vacuum,
    Valve,
    Alarm,
    Printer,
    Other,
}

/// One device, returned by `GET /v1/devices`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Device {
    /// The Thing's UUID: stable across renames and moves; replacing the hardware mints a new one.
    pub id: Uuid,
    /// Current primary path.
    pub path: Path,
    /// Display name, including any suffix needed to distinguish siblings.
    pub name: String,
    /// The exact name the person set, or null when using the integration name.
    #[serde(default)]
    pub user_name: Option<String>,
    /// The device's own name, from its integration. Always sent; empty from hubs that
    /// predate rooms.
    #[serde(default)]
    pub own_name: String,
    /// The room's name, or `null` when the device is in no room.
    pub room: Option<String>,
    /// The room's id (`kitchen`), or `null` when the device is in no room.
    #[serde(default)]
    pub room_id: Option<String>,
    /// Where the room came from: `assigned` (a person put it there, or took it out of every
    /// room), `suggested` (its integration organises devices by room), or `null`.
    #[serde(default)]
    pub room_source: Option<RoomSource>,
    /// Integration that owns the device (empty when unknown).
    pub integration: String,
    pub kind: DeviceKind,
    /// `false` when the hub holds no state for the device, or the device reports itself offline.
    pub available: bool,
    /// One-line state in words, for example `On, 55%`, `No data`, or `Not answering` when its
    /// integration cannot reach it.
    pub summary: String,
    /// When its integration stopped reaching it, in Unix milliseconds; absent while it answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_answering_since_ms: Option<i64>,
    /// Normalised state values (keys depend on `kind`). Empty when nothing is known.
    #[schema(value_type = Object)]
    pub state: serde_json::Map<String, serde_json::Value>,
    /// Schemas the device emits or accepts, sorted.
    pub capabilities: Vec<SchemaName>,
}

/// Response returned by `GET /v1/devices`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DevicesResponse {
    pub devices: Vec<Device>,
    /// Effective command gates by UUID, for callers requesting policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<DevicePolicy>,
    /// Separate recall targets for policy clients. Never counted as devices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub integration_scenes: Vec<IntegrationScene>,
}

/// A scene whose settings live in its integration, outside the hub's scene store.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct IntegrationScene {
    pub id: Uuid,
    pub path: Path,
    pub name: String,
    pub room: Option<String>,
    pub room_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DevicePolicy {
    /// Readable retained inputs for the agent's live projection, by schema family.
    /// Absent from ordinary listings. Never expose these as tool output.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub readings: std::collections::BTreeMap<String, serde_json::Value>,
    /// Only these readable facts can replace a retained reading. In particular,
    /// a momentary button press is not a new device state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained: Option<Vec<SchemaName>>,
    pub hazard: safety::HazardClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_override: Option<safety::HumanOverrideLease>,
    pub id: Uuid,
    pub commands: Vec<CommandPolicy>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct CommandPolicy {
    pub schema: SchemaName,
    pub plan: safety::ActuationPlan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetProtectedLoad {
    pub protected: bool,
}

/// One room, returned by `GET /v1/rooms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Room {
    /// Stable slug of the room name, for example `living-room`.
    pub id: String,
    /// Human room name, for example `Living Room`.
    pub name: String,
    pub device_count: usize,
}

/// Response returned by `GET /v1/rooms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoomsResponse {
    pub rooms: Vec<Room>,
    /// Why the rooms the person set are not loaded (their file cannot be used), so every
    /// device shows in no room until it is fixed; absent when they are loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_loaded: Option<String>,
    /// Short sentences about the hub's files that need a person's attention: a file it
    /// cannot use, one changed by hand that it reads at the next start, copies it kept of
    /// files changed by hand. Never a file's contents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// SSE data frame emitted under `event: wrath` for each delivered Event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EventFrame {
    pub id: EventId,
    pub event: Event,
}

/// SSE control frame emitted under `event: control` for stream lifecycle transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamControl {
    /// Agent directory invalidation. A missing id means the full projection.
    DevicePolicyChanged { id: Option<Uuid> },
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
#[into_params(parameter_in = Query)]
pub struct EventStreamQuery {
    /// Path glob filter (defaults to `/**`).
    pub path_glob: Option<String>,
    /// Schema pattern filter (`*`, `family`, or `family@major`; defaults to `*`).
    pub schema: Option<String>,
    /// Delivery class: `latest` (default) or `reliable`.
    pub delivery: Option<String>,
    /// Bounded queue capacity, clamped to `1..=4096`. Defaults to 64 for a live-only stream;
    /// a stream that replays retained state always gets at least 4096.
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

/// Optional request bindings for HTTP callers, checked before submission.
pub const IDEMPOTENCY_KEY: &str = "idempotency-key";
pub const EXPECTED_DEVICE: &str = "x-wrath-expected-device";

pub fn valid_change_key(key: &str) -> bool {
    (1..=128).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_graphic())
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

/// Queue the exact change for an administrator. A request never grants permission.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestApproval {
    pub device_id: Uuid,
    pub request: SubmitRequestBody,
    pub reason: String,
}

/// Public reference only. The fields used to sign a decision stay in the owner's queue.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApprovalTicket {
    pub approval_id: Uuid,
    pub device_id: Uuid,
    pub requested_by: String,
    pub requested_change: String,
    pub reason: String,
    pub expires_at_ms: i64,
    pub hazard: safety::HazardClass,
}

/// Response body for `POST /v1/requests` containing either the adapter's `Response`
/// or the bus's synthetic `Rejection` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RequestResponse {
    pub correlation_id: CorrelationId,
    pub outcome: Event,
    /// Set only by the hub, outside the integration's answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<safety::ChangeReceipt>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UndoAction {
    pub undo_token: safety::UndoHandle,
}

#[derive(Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct UndoReport {
    pub reverted: Vec<Uuid>,
    pub skipped_modified: Vec<Uuid>,
    pub unconfirmed: Vec<Uuid>,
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

/// A gateway may require the hub to reject every non-agent session, including
/// after a change of role. The dev value requests a loopback-only downgrade.
pub const AGENT_SESSION_HEADER: &str = "x-wrath-agent-session";
pub const AGENT_DEV_SESSION: &str = "local-stdio-dev";

/// Response body for `GET /v1/grants` returning the authenticated principal's own grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GrantsResponse {
    #[serde(default)]
    pub role: Option<wrath_core::household::PrincipalRole>,
    /// Absent on older hubs. A client requiring a specific principal must fail closed.
    #[serde(default)]
    pub kind: Option<PrincipalKind>,
    #[serde(default)]
    pub subscriber_class: Option<SubscriberClass>,
    #[serde(default)]
    pub critical_rule: Option<wrath_core::CriticalRule>,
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

/// Uniform error returned by every HTTP endpoint, including framework rejections
/// (malformed JSON, unknown route, wrong method, oversized body, wrong content type).
///
/// On the wire this is the envelope `{"error": {"code": "...", "message": "..."}}`
/// ([`ApiErrorEnvelope`]); the flat fields here are only the Rust-side shape. `code` is a
/// stable `snake_case` identifier for programs; `message` is a plain sentence for people.
/// Deserializing also accepts the older flat `{"code", "message"}` form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "ApiErrorEnvelope", from = "ApiErrorWire")]
pub struct ApiErrorResponse {
    pub code: String,
    pub message: String,
}

/// The `error` member of [`ApiErrorEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiErrorDetail {
    /// Stable `snake_case` identifier, for example `invalid_token`.
    pub code: String,
    /// Plain sentence saying what happened and what to do next.
    pub message: String,
    /// The form field the problem is about, when there is one (integration routes only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

/// Wire form of every HTTP error: `{"error": {"code", "message"}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiErrorEnvelope {
    pub error: ApiErrorDetail,
}

impl From<ApiErrorResponse> for ApiErrorEnvelope {
    fn from(value: ApiErrorResponse) -> Self {
        Self {
            error: ApiErrorDetail {
                code: value.code,
                message: value.message,
                field: None,
            },
        }
    }
}

/// Accepts both the envelope and the older flat form when reading an error body.
#[derive(Deserialize)]
#[serde(untagged)]
enum ApiErrorWire {
    Envelope(ApiErrorEnvelope),
    Flat(ApiErrorDetail),
}

impl From<ApiErrorWire> for ApiErrorResponse {
    fn from(value: ApiErrorWire) -> Self {
        let detail = match value {
            ApiErrorWire::Envelope(envelope) => envelope.error,
            ApiErrorWire::Flat(detail) => detail,
        };
        Self {
            code: detail.code,
            message: detail.message,
        }
    }
}

// OpenAPI path specifications (single source of truth for all HTTP endpoints).
#[allow(dead_code)]
mod openapi_paths {
    use super::*;

    #[utoipa::path(
        get,
        path = "/v1/hub",
        tag = "system",
        responses(
            (status = 200, description = "Identifies the hub. Needs no access token.", body = HubInfoResponse),
            (status = 401, description = "No token is needed, but a token that is sent is checked: a wrong, expired or revoked one is refused", body = ApiErrorEnvelope)
        )
    )]
    pub fn get_hub() {}

    #[utoipa::path(
        get,
        path = "/v1/health",
        tag = "system",
        responses(
            (status = 200, description = "Hub health: `degraded` when an integration has failed or is retrying. Needs no access token.", body = HealthResponse),
            (status = 401, description = "No token is needed, but a token that is sent is checked: a wrong, expired or revoked one is refused", body = ApiErrorEnvelope)
        )
    )]
    pub fn get_health() {}

    #[utoipa::path(
        get,
        path = "/v1/integrations",
        tag = "home",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Status of every configured integration (empty when none have reported)", body = IntegrationsResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope)
        )
    )]
    pub fn list_integrations() {}

    #[utoipa::path(
        get,
        path = "/v1/devices",
        params(("policy" = Option<bool>, Query, description = "Include effective command gates and revisions")),
        tag = "home",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Devices visible to the caller, with their current state in words and values", body = DevicesResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope)
        )
    )]
    pub fn list_devices() {}

    #[utoipa::path(
        get, path = "/v1/devices/{id}/snapshot", tag = "home",
        params(("id" = Uuid, Path, description = "Camera device id")),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Current JPEG still, at most 4 MiB", body = inline(String),
                content_type = "image/jpeg", headers(("Cache-Control" = String, description = "no-store"))),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 404, description = "Camera or still unavailable to this caller", body = ApiErrorEnvelope)
        )
    )]
    pub fn camera_snapshot() {}

    #[utoipa::path(
        post, path = "/v1/statistics", tag = "home",
        security(("bearer_capability" = [])),
        request_body = DeviceStatisticsRequest,
        responses(
            (status = 200, description = "Numeric rollups from readable device metrics", body = DeviceStatisticsResponse),
            (status = 400, description = "Invalid device selector, metric or time window", body = ApiErrorEnvelope),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 404, description = "Device unavailable to this caller", body = ApiErrorEnvelope),
            (status = 503, description = "Recording disabled or unavailable", body = ApiErrorEnvelope)
        )
    )]
    pub fn device_statistics() {}

    #[utoipa::path(
        get,
        path = "/v1/rooms",
        tag = "home",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Every room, empty ones included: the rooms people made in the order they were made, then the rooms devices suggest, by name", body = RoomsResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope)
        )
    )]
    pub fn list_rooms() {}

    #[utoipa::path(
        get,
        path = "/v1/approvals",
        tag = "grants",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Changes still waiting for approval that the caller asked for or may approve", body = ApprovalsResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope)
        )
    )]
    pub fn list_approvals() {}

    #[utoipa::path(
        get,
        path = "/v1/openapi.json",
        tag = "system",
        responses(
            (status = 200, description = "OpenAPI 3.1 specification JSON. Needs no access token.", body = serde_json::Value),
            (status = 401, description = "No token is needed, but a token that is sent is checked: a wrong, expired or revoked one is refused", body = ApiErrorEnvelope)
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
            (status = 200, description = "Server-Sent Events stream: `event: wrath` frames are EventFrame, `event: control` frames are StreamControl", content_type = "text/event-stream", body = EventFrame),
            (status = 400, description = "Invalid path_glob, schema, or delivery query parameter", body = ApiErrorEnvelope),
            (status = 401, description = "Missing, expired, or revoked capability token", body = ApiErrorEnvelope),
            (status = 403, description = "Requested filter exceeds capability token scope", body = ApiErrorEnvelope)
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
            (status = 400, description = "Invalid path, unregistered schema, or causality loop", body = ApiErrorEnvelope),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorEnvelope),
            (status = 403, description = "Denied by GrantTable or capability token scope; `not_owner` when the device belongs to an integration, which alone reports its facts", body = ApiErrorEnvelope),
            (status = 429, description = "Grant rate limit exceeded", body = ApiErrorEnvelope),
            (status = 503, description = "Reliable subscriber queue is full (backpressure)", body = ApiErrorEnvelope)
        )
    )]
    pub fn emit_event() {}

    #[utoipa::path(
        post,
        path = "/v1/requests",
        tag = "requests",
        params(
            ("Idempotency-Key" = Option<String>, Header, description = "Reuse the same key for retries of the same request, for five minutes on this hub boot"),
            ("X-Wrath-Expected-Device" = Option<Uuid>, Header, description = "Refuse if the path now resolves to another device")
        ),
        request_body = SubmitRequestBody,
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Correlated Response, or a synthetic Rejection event when the device did not answer in time, nothing handles it, or the hub stopped a loop or too many changes", body = RequestResponse),
            (status = 400, description = "Invalid request body, unknown path, or unregistered schema", body = ApiErrorEnvelope),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorEnvelope),
            (status = 403, description = "`not_allowed`: this access may not make that change, or no one approved it; also a reserved schema", body = ApiErrorEnvelope),
            (status = 409, description = "Device replaced, request still in flight, or key used for another change", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_payload`: the device does not take that payload", body = ApiErrorEnvelope),
            (status = 429, description = "Pending request or ask limit exceeded", body = ApiErrorEnvelope)
        )
    )]
    pub fn submit_request() {}

    #[utoipa::path(
        post, path = "/v1/requests/preview", tag = "requests",
        request_body = SubmitRequestBody, security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Current effective gate, limits and state revision without dispatch", body = safety::ActuationPlan),
            (status = 401, description = "A valid access token is required", body = ApiErrorEnvelope),
            (status = 403, description = "The target is outside this access", body = ApiErrorEnvelope)
        )
    )]
    pub fn preview_request() {}

    #[utoipa::path(
        post, path = "/v1/approvals", tag = "requests",
        request_body = RequestApproval, security(("bearer_capability" = [])),
        responses(
            (status = 202, description = "Change waiting for an administrator", body = ApprovalTicket),
            (status = 401, description = "A valid access token is required", body = ApiErrorEnvelope),
            (status = 403, description = "This change cannot be queued", body = ApiErrorEnvelope),
            (status = 409, description = "The device was replaced", body = ApiErrorEnvelope),
            (status = 429, description = "Too many pending requests", body = ApiErrorEnvelope),
            (status = 503, description = "Approval queue unavailable", body = ApiErrorEnvelope)
        )
    )]
    pub fn request_approval() {}

    #[utoipa::path(
        post, path = "/v1/requests/undo", tag = "requests",
        request_body = UndoAction, security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Device outcomes", body = UndoReport),
            (status = 401, description = "A valid access token is required", body = ApiErrorEnvelope),
            (status = 404, description = "No live receipt for this caller", body = ApiErrorEnvelope)
        )
    )]
    pub fn undo_action() {}

    #[utoipa::path(
        put, path = "/v1/devices/{id}/protected-load", tag = "home",
        params(("id" = Uuid, Path, description = "The device UUID")),
        request_body = SetProtectedLoad, security(("bearer_capability" = [])),
        responses(
            (status = 204, description = "The owner's assignment was saved"),
            (status = 401, description = "A valid access token is required", body = ApiErrorEnvelope),
            (status = 403, description = "Only an owner may assign protection", body = ApiErrorEnvelope),
            (status = 404, description = "Unknown device", body = ApiErrorEnvelope)
        )
    )]
    pub fn set_protected_load() {}

    #[utoipa::path(
        get,
        path = "/v1/paths",
        tag = "discovery",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Thing paths visible to the authenticated principal", body = PathsResponse),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorEnvelope)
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
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorEnvelope)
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
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorEnvelope)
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
            (status = 400, description = "Mismatched correlation_id, payload_hash, or expired approval", body = ApiErrorEnvelope),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorEnvelope),
            (status = 403, description = "Principal not permitted to approve Ask requests", body = ApiErrorEnvelope),
            (status = 404, description = "Pending approval_id not found", body = ApiErrorEnvelope)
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
                        .description(Some(
                            "Access token: the hub's own token (see `wrathd token`), a member token \
                             (`wrath_p_...`), or a short-lived capability token (`wrath_cap_...`).",
                        ))
                        .build(),
                ),
            );
        }
    }
}

/// Complete OpenAPI 3.1 specification generated directly from `wrath-core` and `wrath-protocol`.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Wrath API",
        description = "Schema-first public client-server HTTP + SSE API for Wrath. Generated directly from wrath-core primitives."
    ),
    modifiers(&BearerSecurityAddon),
    paths(
        openapi_paths::get_hub,
        openapi_paths::get_health,
        openapi_paths::list_integrations,
        openapi_paths::list_devices,
        openapi_paths::camera_snapshot,
        openapi_paths::device_statistics,
        openapi_paths::list_rooms,
        rooms::paths::create_room,
        rooms::paths::rename_room,
        rooms::paths::delete_room,
        rooms::paths::set_device_room,
        rooms::paths::rename_device,
        openapi_paths::list_approvals,
        openapi_paths::get_openapi,
        openapi_paths::stream_events,
        openapi_paths::emit_event,
        openapi_paths::submit_request,
        openapi_paths::preview_request,
        openapi_paths::request_approval,
        openapi_paths::undo_action,
        openapi_paths::set_protected_load,
        openapi_paths::list_paths,
        openapi_paths::list_schemas,
        openapi_paths::list_grants,
        openapi_paths::submit_approval,
        integration_admin::paths::catalog,
        integration_admin::paths::found,
        integration_admin::paths::settings,
        integration_admin::paths::add,
        integration_admin::paths::change,
        integration_admin::paths::remove,
        integration_admin::paths::start_pairing,
        integration_admin::paths::get_pairing,
        integration_admin::paths::continue_pairing,
        integration_admin::paths::cancel_pairing,
        integration_admin::paths::homekit_pairing,
        integration_admin::paths::start_homekit_pairing,
        error_logs::paths::get_error_logs,
        error_logs::paths::clear_error_logs,
        error_logs::paths::put_error_log_settings,
    ),
    components(schemas(
        // Protocol envelopes
        HubInfoResponse,
        HealthResponse,
        IntegrationCounts,
        IntegrationState,
        IntegrationStatus,
        IntegrationsResponse,
        PendingApproval,
        ApprovalsResponse,
        DeviceKind,
        Device,
        DevicesResponse,
        DeviceStatisticsRequest,
        DeviceStatisticsResponse,
        StatisticsBucket,
        MetricSeries,
        MetricBucket,
        Room,
        RoomsResponse,
        RoomSource,
        CreateRoomRequest,
        RenameRoomRequest,
        RoomResponse,
        RemovedRoomResponse,
        DeviceRoomRequest,
        SetProtectedLoad,
        DevicePolicy,
        CommandPolicy,
        safety::ActuationPlan,
        safety::ActionGate,
        safety::PolicyRefusal,
        safety::ValueClamp,
        safety::HumanOverrideLease,
        safety::HazardClass,
        safety::StateRevision,
        wrath_core::CriticalRule,
        DeviceNameRequest,
        DeviceResponse,
        EventFrame,
        StreamControl,
        EventStreamQuery,
        EmitEventRequest,
        EmitEventResponse,
        SubmitRequestBody,
        RequestApproval,
        ApprovalTicket,
        UndoAction,
        UndoReport,
        safety::ChangeReceipt,
        safety::UndoHandle,
        RequestResponse,
        PathsResponse,
        SchemasResponse,
        GrantsResponse,
        ApprovalDecisionRequest,
        ApprovalDecisionResponse,
        ApiErrorEnvelope,
        ApiErrorDetail,
        // Adding, changing and removing integrations from the app
        IntegrationConnection,
        AddMethod,
        CatalogState,
        FieldKind,
        SelectOption,
        FormField,
        CatalogStep,
        CatalogEntry,
        CatalogResponse,
        FoundItem,
        FoundResponse,
        AddIntegrationRequest,
        SettingsSource,
        IntegrationChangeResponse,
        ChangeIntegrationRequest,
        SecretState,
        IntegrationSettings,
        PairingState,
        PairingStep,
        PairingProblem,
        PairingIntegration,
        PairingResponse,
        ContinuePairingRequest,
        HomekitPairingResponse,
        RemovedIntegrationResponse,
        // Local-only redacted error logs
        ErrorLogEntry,
        ErrorLogsQuery,
        ErrorLogsResponse,
        ErrorLogSettingsRequest,
        ErrorLogSettingsResponse,
        ErrorLogsClearResponse,
        // Core primitives (derived directly from wrath-core, zero duplication)
        ThingId,
        wrath_core::Path,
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
        wrath_core::household::PrincipalRole,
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
    let mut spec =
        serde_json::to_value(openapi_document()).expect("OpenAPI spec serialization cannot fail");
    document_body_errors(&mut spec);
    document_stream_frames(&mut spec);
    spec
}

/// Every operation that takes a JSON body answers a body it cannot use the same way, whatever
/// the route: these statuses are listed on each such operation, beside its own.
fn document_body_errors(spec: &mut serde_json::Value) {
    let error = serde_json::json!({ "$ref": "#/components/schemas/ApiErrorEnvelope" });
    let response = |description: &str| {
        serde_json::json!({
            "description": description,
            "content": { "application/json": { "schema": error.clone() } }
        })
    };
    const INVALID_BODY: &str = "`invalid_body`: a member is missing or has a value of the wrong type, such as a path or schema name that is not well formed";
    let Some(paths) = spec.get_mut("paths").and_then(serde_json::Value::as_object_mut) else {
        return;
    };
    for operations in paths.values_mut() {
        let Some(operations) = operations.as_object_mut() else {
            continue;
        };
        for operation in operations.values_mut() {
            if operation.get("requestBody").is_none() {
                continue;
            }
            let Some(responses) = operation.get_mut("responses").and_then(serde_json::Value::as_object_mut) else {
                continue;
            };
            match responses.get_mut("400").and_then(|r| r.get_mut("description")) {
                Some(serde_json::Value::String(text)) if !text.contains("invalid_json") => {
                    text.push_str("; `invalid_json`: the body is not valid JSON");
                }
                Some(_) => {}
                None => {
                    responses.insert("400".into(), response("`invalid_json`: the body is not valid JSON"));
                }
            }
            responses.entry("413").or_insert_with(|| {
                response("`payload_too_large`: the body is larger than the hub takes")
            });
            responses.entry("415").or_insert_with(|| {
                response("`unsupported_media_type`: the body was not sent as `application/json`")
            });
            match responses.get_mut("422").and_then(|r| r.get_mut("description")) {
                Some(serde_json::Value::String(text)) => {
                    text.push_str("; ");
                    text.push_str(INVALID_BODY);
                }
                _ => {
                    responses.insert("422".into(), response(INVALID_BODY));
                }
            }
        }
    }
}

/// The event stream sends two kinds of frame: `event: wrath` frames ([`EventFrame`]) and
/// `event: control` frames ([`StreamControl`]); its documented schema is either.
fn document_stream_frames(spec: &mut serde_json::Value) {
    let pointer = "/paths/~1v1~1events/get/responses/200/content/text~1event-stream/schema";
    if let Some(schema) = spec.pointer_mut(pointer) {
        *schema = serde_json::json!({
            "oneOf": [
                { "$ref": "#/components/schemas/EventFrame" },
                { "$ref": "#/components/schemas/StreamControl" }
            ]
        });
    }
}

/// Returns a deterministic pretty-printed OpenAPI 3.1.0 JSON string (for `docs/openapi/v1.json`).
pub fn openapi_spec_pretty() -> String {
    let mut s = serde_json::to_string_pretty(&openapi_spec())
        .expect("OpenAPI spec pretty serialization cannot fail");
    s.push('\n');
    s
}
