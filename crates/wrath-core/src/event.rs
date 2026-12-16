//! Immutable Event primitive, Causality envelope, Provenance taint tracking,
//! and canonical payload hashing for Ask approval binding.

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::RejectionReason;
use crate::grant::PrincipalId;
use crate::path::{monotonic_utc_now, Path, ThingId};
use crate::schema::SchemaName;

/// Default causality hop budget for newly created root events.
pub const DEFAULT_HOP_COUNT: u8 = 16;

/// Immutable UUIDv7 identifier for a single Event.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
#[serde(transparent)]
pub struct EventId(pub Uuid);

impl EventId {
    /// Mints a new time-sortable UUIDv7 event identifier.
    pub fn mint() -> Self {
        Self(Uuid::now_v7())
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Correlation identifier pairing a Request event with its Response or Rejection.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
#[serde(transparent)]
pub struct CorrelationId(pub Uuid);

impl CorrelationId {
    /// Mints a new UUIDv7 correlation identifier.
    pub fn mint() -> Self {
        Self(Uuid::now_v7())
    }
}

impl fmt::Display for CorrelationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Identifier of an EventBus instance, recorded in `visited_buses` for federation loop prevention.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(transparent)]
pub struct BusId(pub String);

impl BusId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BusId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Origin actor classification for Invariant 9 (provenance tracking).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// A local control reported by the owning adapter through its dedicated context.
    PhysicalControl,
    /// Directly initiated by a verified human principal.
    Human,
    /// Initiated by a deterministic adapter or flow.
    #[default]
    Adapter,
    /// Originated from external untrusted data (webhooks, public feeds, untrusted names).
    ExternalUntrusted,
    /// Produced or mediated by a language model / autonomous agent.
    LlmDerived,
}

/// Monotonically inherited provenance metadata carried on every Event (Invariant 9).
///
/// Once `tainted_by_external` or `llm_derived` becomes `true` anywhere in the
/// `caused_by` causal chain, it can never be cleared by downstream actors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, ToSchema)]
pub struct Provenance {
    pub origin: Origin,
    pub tainted_by_external: bool,
    pub llm_derived: bool,
}

impl Provenance {
    /// Creates root provenance from an actor origin.
    pub fn from_origin(origin: Origin) -> Self {
        Self {
            origin,
            tainted_by_external: matches!(origin, Origin::ExternalUntrusted),
            llm_derived: matches!(origin, Origin::LlmDerived),
        }
    }

    /// Derives child provenance monotonically from `parent` and the current `actor_origin`.
    pub fn derive(parent: &Provenance, actor_origin: Origin) -> Self {
        Self {
            origin: actor_origin,
            tainted_by_external: parent.tainted_by_external
                || matches!(actor_origin, Origin::ExternalUntrusted),
            llm_derived: parent.llm_derived || matches!(actor_origin, Origin::LlmDerived),
        }
    }

    /// Merges a known parent's provenance into `self` monotonically so a caller
    /// cannot strip taint flags when setting `caused_by`.
    pub fn merge_parent(&self, parent: &Provenance) -> Self {
        Self {
            origin: self.origin,
            tainted_by_external: self.tainted_by_external
                || parent.tainted_by_external
                || matches!(self.origin, Origin::ExternalUntrusted),
            llm_derived: self.llm_derived
                || parent.llm_derived
                || matches!(self.origin, Origin::LlmDerived),
        }
    }

    /// Returns `true` if this event is both LLM-derived and tainted by external untrusted input.
    pub fn is_tainted_llm(&self) -> bool {
        self.llm_derived && self.tainted_by_external
    }
}

/// Causality envelope preventing multi-hop and federation loops (Invariant 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Causality {
    /// Shared trace identifier across a causal chain.
    pub trace_id: Uuid,
    /// Immediate causal parent event, if any.
    pub caused_by: Option<EventId>,
    /// Remaining hop budget; the bus rejects `0` and decrements on dispatch.
    pub hop_count: u8,
    /// Bus instances that have already routed this event (prevents federation loops).
    pub visited_buses: Vec<BusId>,
}

impl Causality {
    /// Creates a new root causality envelope with the default hop budget.
    pub fn root() -> Self {
        Self {
            trace_id: Uuid::now_v7(),
            caused_by: None,
            hop_count: DEFAULT_HOP_COUNT,
            visited_buses: Vec::new(),
        }
    }

    /// Creates a root causality envelope with an explicit hop budget.
    pub fn with_hops(hop_count: u8) -> Self {
        Self {
            trace_id: Uuid::now_v7(),
            caused_by: None,
            hop_count,
            visited_buses: Vec::new(),
        }
    }

    /// Derives a child causality envelope from a parent event.
    ///
    /// Preserves `trace_id`, links `caused_by`, keeps the remaining `hop_count`
    /// already decremented when the parent was delivered by the bus, and preserves
    /// `visited_buses` so federation loop detection cannot be bypassed via derivation.
    pub fn caused_by_event(parent: &Event) -> Self {
        Self {
            trace_id: parent.causality.trace_id,
            caused_by: Some(parent.id),
            hop_count: parent.causality.hop_count,
            visited_buses: parent.causality.visited_buses.clone(),
        }
    }
}

/// Discriminator distinguishing facts, correlated requests, responses, and synthetic rejections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    /// An immutable observation of something that happened.
    Fact,
    /// A command/query requesting an owning adapter to act within `deadline_ms`.
    Request {
        correlation_id: CorrelationId,
        deadline_ms: u64,
    },
    /// Confirmation/answer emitted by the owning adapter for a prior request.
    Response { correlation_id: CorrelationId },
    /// Synthetic rejection emitted by the bus (Invariant 6).
    Rejection {
        correlation_id: CorrelationId,
        reason: RejectionReason,
    },
}

/// Core Event primitive: an immutable fact routed by `EventBus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Event {
    pub id: EventId,
    pub thing_id: ThingId,
    pub path: Path,
    pub schema: SchemaName,
    pub timestamp: DateTime<Utc>,
    pub payload: serde_json::Value,
    pub kind: EventKind,
    pub causality: Causality,
    pub(crate) provenance: Provenance,
    pub emitter: PrincipalId,
    /// Optional idempotency key used by `DeliveryClass::Reliable` routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

impl Event {
    /// Constructs a new root `Fact` event.
    pub fn fact(
        thing_id: ThingId,
        path: Path,
        schema: SchemaName,
        payload: serde_json::Value,
        emitter: PrincipalId,
        origin: Origin,
    ) -> Self {
        Self {
            id: EventId::mint(),
            thing_id,
            path,
            schema,
            timestamp: monotonic_utc_now(),
            payload,
            kind: EventKind::Fact,
            causality: Causality::root(),
            provenance: Provenance::from_origin(origin),
            emitter,
            idempotency_key: None,
        }
    }

    /// Constructs a new `Request` event with a fresh `CorrelationId` and `deadline_ms`.
    pub fn request(
        thing_id: ThingId,
        path: Path,
        schema: SchemaName,
        payload: serde_json::Value,
        deadline_ms: u64,
        emitter: PrincipalId,
        origin: Origin,
    ) -> Self {
        Self {
            id: EventId::mint(),
            thing_id,
            path,
            schema,
            timestamp: monotonic_utc_now(),
            payload,
            kind: EventKind::Request {
                correlation_id: CorrelationId::mint(),
                deadline_ms,
            },
            causality: Causality::root(),
            provenance: Provenance::from_origin(origin),
            emitter,
            idempotency_key: None,
        }
    }

    /// Constructs a `Response` event causally linked to `request`.
    pub fn response_to(
        request: &Event,
        schema: SchemaName,
        payload: serde_json::Value,
        emitter: PrincipalId,
        origin: Origin,
    ) -> Self {
        let correlation_id = match request.kind {
            EventKind::Request { correlation_id, .. } => correlation_id,
            EventKind::Response { correlation_id } => correlation_id,
            EventKind::Rejection { correlation_id, .. } => correlation_id,
            EventKind::Fact => CorrelationId::mint(),
        };
        Self {
            id: EventId::mint(),
            thing_id: request.thing_id,
            path: request.path.clone(),
            schema,
            timestamp: monotonic_utc_now(),
            payload,
            kind: EventKind::Response { correlation_id },
            causality: Causality::caused_by_event(request),
            provenance: Provenance::derive(&request.provenance, origin),
            emitter,
            idempotency_key: None,
        }
    }

    /// Constructs a derived event caused by `parent`, inheriting trace and provenance monotonically.
    #[allow(clippy::too_many_arguments)]
    pub fn derived_from(
        parent: &Event,
        thing_id: ThingId,
        path: Path,
        schema: SchemaName,
        payload: serde_json::Value,
        kind: EventKind,
        emitter: PrincipalId,
        origin: Origin,
    ) -> Self {
        Self {
            id: EventId::mint(),
            thing_id,
            path,
            schema,
            timestamp: monotonic_utc_now(),
            payload,
            kind,
            causality: Causality::caused_by_event(parent),
            provenance: Provenance::derive(&parent.provenance, origin),
            emitter,
            idempotency_key: None,
        }
    }

    /// Attaches an idempotency key for `DeliveryClass::Reliable` deduplication.
    pub fn with_idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.idempotency_key = Some(key.into());
        self
    }

    /// Overrides the causality envelope (for example, to test hop limits or federation).
    pub fn with_causality(mut self, causality: Causality) -> Self {
        self.causality = causality;
        self
    }

    /// The origin of a draft or deserialized event is only a claim. The kernel
    /// stamps the registered principal's origin and merges causal taint on admission.
    ///
    /// ```compile_fail
    /// fn forge(event: &mut wrath_core::Event) {
    ///     event.provenance = wrath_core::Provenance::default();
    /// }
    /// ```
    pub fn provenance(&self) -> Provenance {
        self.provenance
    }

    /// Additional inputs can only add taint, never change the origin or clear flags.
    pub fn inherit_taint(&mut self, input: &Provenance) {
        self.provenance = self.provenance.merge_parent(input);
    }

    /// Returns the correlation id if this event is a Request, Response, or Rejection.
    pub fn correlation_id(&self) -> Option<CorrelationId> {
        match self.kind {
            EventKind::Fact => None,
            EventKind::Request { correlation_id, .. }
            | EventKind::Response { correlation_id }
            | EventKind::Rejection { correlation_id, .. } => Some(correlation_id),
        }
    }
}

/// Payload emitted under `grant.ask@1` when a request suspends for approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GrantAskPayload {
    pub approval_id: Uuid,
    pub correlation_id: CorrelationId,
    /// Canonical SHA-256 hex digest of `(thing_id, schema, payload)`.
    pub payload_hash: String,
    pub expires_at: DateTime<Utc>,
    pub principal: PrincipalId,
    pub thing_id: ThingId,
    pub path: Path,
    pub schema: SchemaName,
    pub request_event_id: EventId,
    /// A protected-load request with the requester's own explanation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub explicit: bool,
    pub reason: String,
}

/// Payload emitted under `grant.approved@1` or `grant.denied@1` to resolve a pending Ask.
///
/// The bus verifies exact equality on `approval_id`, `correlation_id`, `payload_hash`,
/// and expiration before releasing the suspended request (preventing approval replay).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GrantApprovalPayload {
    pub approval_id: Uuid,
    pub correlation_id: CorrelationId,
    /// Canonical SHA-256 hex digest matching the suspended request.
    pub payload_hash: String,
    pub expires_at: DateTime<Utc>,
    pub approved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Recursively canonicalizes a JSON value by sorting object keys deterministically.
fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

/// Computes the canonical lowercase hex SHA-256 digest binding an `Ask` approval
/// to the exact target `ThingId`, `SchemaName`, and request `payload`.
pub fn compute_request_payload_hash(
    thing_id: ThingId,
    schema: &SchemaName,
    payload: &serde_json::Value,
) -> String {
    let canonical = serde_json::json!({
        "thing_id": {
            "id": thing_id.id,
            "generation": thing_id.generation,
        },
        "schema": schema.as_str(),
        "payload": canonicalize_json(payload),
    });
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn additional_inputs_can_only_add_taint() {
        let mut event = Event::fact(
            ThingId::mint(),
            Path::new("/source").unwrap(),
            SchemaName::adapter_health(),
            serde_json::json!({}),
            PrincipalId::new("/adapter").unwrap(),
            Origin::LlmDerived,
        );
        event.inherit_taint(&Provenance::from_origin(Origin::ExternalUntrusted));
        event.inherit_taint(&Provenance::from_origin(Origin::Human));
        assert_eq!(event.provenance().origin, Origin::LlmDerived);
        assert!(event.provenance().is_tainted_llm());
    }
}
