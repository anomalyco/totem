//! Declarative, serializable data definitions for Flows, predicates, transforms,
//! emit actions, authorization policies, and dynamic flow management schemas.

use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_core::{
    DeliveryClass, GrantTarget, Origin, Path, PrincipalId, RouteFilter, SafetyClass, Schema,
    SchemaName, MAX_REQUEST_DEADLINE_MS,
};

/// Management request/response schema names owned by the Flow Engine Adapter.
pub const FLOW_UPSERT_REQUEST_SCHEMA: &str = "flow.upsert.request@1";
pub const FLOW_UPSERT_RESPONSE_SCHEMA: &str = "flow.upsert.response@1";
pub const FLOW_REMOVE_REQUEST_SCHEMA: &str = "flow.remove.request@1";
pub const FLOW_REMOVE_RESPONSE_SCHEMA: &str = "flow.remove.response@1";
pub const FLOW_LIST_REQUEST_SCHEMA: &str = "flow.list.request@1";
pub const FLOW_LIST_RESPONSE_SCHEMA: &str = "flow.list.response@1";

/// Minimum allowed debounce window in milliseconds.
pub const MIN_DEBOUNCE_WINDOW_MS: u64 = 1;

/// Maximum allowed debounce window in milliseconds (1 hour).
pub const MAX_DEBOUNCE_WINDOW_MS: u64 = 3_600_000;

/// Minimum allowed request deadline in milliseconds.
pub const MIN_FLOW_REQUEST_DEADLINE_MS: u64 = 1;

/// Maximum allowed request deadline in milliseconds (aligned with `totem-core`).
pub const MAX_FLOW_REQUEST_DEADLINE_MS: u64 = MAX_REQUEST_DEADLINE_MS;

/// Maximum number of transform steps permitted in a single `Pipeline`.
pub const MAX_PIPELINE_STEPS: usize = 32;

/// Maximum number of emit actions permitted in a single `FlowSpec`.
pub const MAX_EMIT_ACTIONS: usize = 64;

/// Maximum number of filter predicates permitted in a single `FlowSpec`.
pub const MAX_FILTER_PREDICATES: usize = 64;

pub fn flow_upsert_request_schema_name() -> SchemaName {
    SchemaName::parse(FLOW_UPSERT_REQUEST_SCHEMA).expect("static schema valid")
}

pub fn flow_upsert_response_schema_name() -> SchemaName {
    SchemaName::parse(FLOW_UPSERT_RESPONSE_SCHEMA).expect("static schema valid")
}

pub fn flow_remove_request_schema_name() -> SchemaName {
    SchemaName::parse(FLOW_REMOVE_REQUEST_SCHEMA).expect("static schema valid")
}

pub fn flow_remove_response_schema_name() -> SchemaName {
    SchemaName::parse(FLOW_REMOVE_RESPONSE_SCHEMA).expect("static schema valid")
}

pub fn flow_list_request_schema_name() -> SchemaName {
    SchemaName::parse(FLOW_LIST_REQUEST_SCHEMA).expect("static schema valid")
}

pub fn flow_list_response_schema_name() -> SchemaName {
    SchemaName::parse(FLOW_LIST_RESPONSE_SCHEMA).expect("static schema valid")
}

/// Returns all schema descriptors registered by the Flow Engine Adapter.
pub fn flow_management_schemas() -> Vec<Schema> {
    vec![
        Schema::new(
            flow_upsert_request_schema_name(),
            json!({ "type": "object", "required": ["spec"] }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description("Request to add or replace a declarative FlowSpec"),
        Schema::new(
            flow_upsert_response_schema_name(),
            json!({ "type": "object", "required": ["ok", "id", "replaced", "active_flows"] }),
        )
        .with_description("Confirmation response for flow.upsert.request@1"),
        Schema::new(
            flow_remove_request_schema_name(),
            json!({ "type": "object", "required": ["id"] }),
        )
        .with_description("Request to remove an active flow by id"),
        Schema::new(
            flow_remove_response_schema_name(),
            json!({ "type": "object", "required": ["ok", "id", "removed", "active_flows"] }),
        )
        .with_description("Confirmation response for flow.remove.request@1"),
        Schema::new(
            flow_list_request_schema_name(),
            json!({ "type": "object" }),
        )
        .with_description("Request to list all active declarative flows"),
        Schema::new(
            flow_list_response_schema_name(),
            json!({ "type": "object", "required": ["flows"] }),
        )
        .with_description("Response containing active declarative FlowSpecs"),
    ]
}

fn default_enabled() -> bool {
    true
}

fn default_request_deadline_ms() -> u64 {
    5_000
}

/// Subscription route triggering a Flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerRoute {
    pub filter: RouteFilter,
    #[serde(default)]
    pub delivery: DeliveryClass,
}

impl TriggerRoute {
    pub fn new(filter: RouteFilter) -> Self {
        Self {
            filter,
            delivery: DeliveryClass::Latest { capacity: 64 },
        }
    }

    pub fn with_delivery(mut self, delivery: DeliveryClass) -> Self {
        self.delivery = delivery;
        self
    }
}

/// Event kind selector used in [`FilterPredicate::EventKindIs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKindMatch {
    Fact,
    Request,
    Response,
    Rejection,
}

/// Data-driven predicate evaluated purely over an incoming `Event`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FilterPredicate {
    /// Field at JSON pointer or dot-path equals `value`.
    FieldEquals {
        pointer: String,
        value: serde_json::Value,
    },
    /// Field at JSON pointer or dot-path does not equal `value` (or is missing).
    FieldNotEquals {
        pointer: String,
        value: serde_json::Value,
    },
    /// Field exists and is non-null.
    FieldExists { pointer: String },
    /// Numeric field is strictly greater than `threshold`.
    GreaterThan { pointer: String, threshold: f64 },
    /// Numeric field is greater than or equal to `threshold`.
    GreaterOrEqual { pointer: String, threshold: f64 },
    /// Numeric field is strictly less than `threshold`.
    LessThan { pointer: String, threshold: f64 },
    /// Numeric field is less than or equal to `threshold`.
    LessOrEqual { pointer: String, threshold: f64 },
    /// String field contains `substring`.
    Contains { pointer: String, substring: String },
    /// Incoming event provenance origin matches `origin`.
    OriginIs { origin: Origin },
    /// Incoming event kind matches `kind`.
    EventKindIs { kind: EventKindMatch },
    /// Logical negation of a nested predicate.
    Not { predicate: Box<FilterPredicate> },
    /// Logical OR across nested predicates.
    Any { predicates: Vec<FilterPredicate> },
    /// Logical AND across nested predicates.
    All { predicates: Vec<FilterPredicate> },
}

/// Transformation operation applied to a single field in [`TransformSpec::Map`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum MapOp {
    /// Copies the source JSON value verbatim.
    Copy,
    /// Multiplies a numeric source value by `factor` and adds `offset`.
    Scale {
        factor: f64,
        #[serde(default)]
        offset: f64,
    },
    /// Converts the source value into a string representation.
    ToString,
    /// Emits a fixed constant value regardless of source.
    Constant { value: serde_json::Value },
}

/// Single source-to-target field mapping inside [`TransformSpec::Map`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldMapping {
    /// Target key in the output JSON object.
    pub to: String,
    /// Optional source pointer/dot-path (ignored for [`MapOp::Constant`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Operation to apply.
    pub op: MapOp,
    /// Fallback value if `from` is missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
}

/// Debounce scheduling mode for [`TransformSpec::Debounce`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DebounceMode {
    /// Emits the first event immediately and suppresses subsequent events for `window_ms`.
    #[default]
    Leading,
    /// Delays emission until `window_ms` elapses without another event for the same key,
    /// then emits the most recent buffered event.
    Trailing,
}

/// Pure, declarative transform specification applied to events passing all predicates.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransformSpec {
    /// Passes the incoming payload through unmodified.
    #[default]
    Identity,
    /// Renders a JSON template substituting `{{payload.*}}` and `{{event.*}}` placeholders.
    Template { template: serde_json::Value },
    /// Constructs a JSON object by mapping/scaling fields from the incoming payload.
    Map {
        mappings: Vec<FieldMapping>,
        #[serde(default)]
        preserve_unmapped: bool,
    },
    /// Coalesces partial object payloads per key (defaulting to `event.thing_id`),
    /// retaining the latest non-null values across fields and accumulating monotonic provenance taint.
    Coalesce {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_pointer: Option<String>,
        #[serde(default)]
        fields: Vec<String>,
        #[serde(default)]
        emit_on_change_only: bool,
    },
    /// Suppresses bursts per key within `window_ms` using leading or trailing edge semantics.
    Debounce {
        window_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_pointer: Option<String>,
        #[serde(default)]
        mode: DebounceMode,
    },
    /// Chains multiple transforms sequentially.
    Pipeline { steps: Vec<TransformSpec> },
}

/// Output action emitted by a Flow when triggered and transformed.
///
/// Target Thing identity is ALWAYS resolved authoritatively from `target_path` at
/// emit time (never caller-supplied `ThingId`), and unresolved paths are skipped.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EmitAction {
    /// Emits a derived `Fact` event onto the bus.
    EmitFact {
        target_path: Path,
        schema: SchemaName,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload_override: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key_template: Option<String>,
    },
    /// Submits a derived correlated `Request` event onto the bus (RULES.md Rule 3).
    EmitRequest {
        target_path: Path,
        schema: SchemaName,
        #[serde(default = "default_request_deadline_ms")]
        deadline_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload_override: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key_template: Option<String>,
    },
}

impl EmitAction {
    /// Returns the target `Path` for this emit action.
    pub fn target_path(&self) -> &Path {
        match self {
            Self::EmitFact { target_path, .. } | Self::EmitRequest { target_path, .. } => {
                target_path
            }
        }
    }
}

/// Serializable declarative Flow definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowSpec {
    pub id: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub trigger_route: TriggerRoute,
    #[serde(default)]
    pub filter_predicates: Vec<FilterPredicate>,
    #[serde(default)]
    pub transform: TransformSpec,
    pub emit_actions: Vec<EmitAction>,
}

impl FlowSpec {
    /// Validates structural invariants and resource bounds on a `FlowSpec`.
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() {
            return Err("flow id must be non-empty".to_string());
        }
        if self.emit_actions.is_empty() {
            return Err(format!(
                "flow '{}' must declare at least one emit action",
                self.id
            ));
        }
        if self.emit_actions.len() > MAX_EMIT_ACTIONS {
            return Err(format!(
                "flow '{}' exceeds max emit_actions ({MAX_EMIT_ACTIONS})",
                self.id
            ));
        }
        if self.filter_predicates.len() > MAX_FILTER_PREDICATES {
            return Err(format!(
                "flow '{}' exceeds max filter_predicates ({MAX_FILTER_PREDICATES})",
                self.id
            ));
        }
        for action in &self.emit_actions {
            if let EmitAction::EmitRequest { deadline_ms, .. } = action {
                if *deadline_ms < MIN_FLOW_REQUEST_DEADLINE_MS
                    || *deadline_ms > MAX_FLOW_REQUEST_DEADLINE_MS
                {
                    return Err(format!(
                        "flow '{}' request deadline_ms ({deadline_ms}) must be within [{MIN_FLOW_REQUEST_DEADLINE_MS}, {MAX_FLOW_REQUEST_DEADLINE_MS}]",
                        self.id
                    ));
                }
            }
        }
        validate_transform(&self.transform, 0)?;
        Ok(())
    }
}

fn validate_transform(spec: &TransformSpec, depth: usize) -> Result<(), String> {
    if depth > 8 {
        return Err("transform pipeline nesting exceeds maximum depth (8)".to_string());
    }
    match spec {
        TransformSpec::Debounce { window_ms, .. }
            if *window_ms < MIN_DEBOUNCE_WINDOW_MS || *window_ms > MAX_DEBOUNCE_WINDOW_MS =>
        {
            Err(format!(
                "debounce window_ms ({window_ms}) must be within [{MIN_DEBOUNCE_WINDOW_MS}, {MAX_DEBOUNCE_WINDOW_MS}]"
            ))
        }
        TransformSpec::Pipeline { steps } => {
            if steps.len() > MAX_PIPELINE_STEPS {
                return Err(format!(
                    "pipeline exceeds max steps ({MAX_PIPELINE_STEPS})"
                ));
            }
            for step in steps {
                validate_transform(step, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Authorization policy entry permitting a principal to manage flows within scoped targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowManagerPolicy {
    /// Authorized principal allowed to call `flow.upsert/remove/list.request@1`.
    pub principal: PrincipalId,
    /// Allowed trigger targets (empty means any target covered by the engine's own grants).
    pub allowed_trigger_targets: Vec<GrantTarget>,
    /// Allowed emit target paths (empty means any target covered by the engine's own grants).
    pub allowed_emit_targets: Vec<GrantTarget>,
    /// Whether this principal is allowed to upsert/remove flows when `llm_derived` or
    /// `tainted_by_external` is set. Defaults to `false` (fail-closed).
    pub allow_tainted_or_llm: bool,
}

impl FlowManagerPolicy {
    /// Creates an unrestricted (non-tainted, non-LLM) manager policy for `principal`.
    pub fn allow_principal(principal: PrincipalId) -> Self {
        Self {
            principal,
            allowed_trigger_targets: Vec::new(),
            allowed_emit_targets: Vec::new(),
            allow_tainted_or_llm: false,
        }
    }

    /// Restricts which trigger targets this manager may subscribe flows to.
    pub fn with_trigger_targets(mut self, targets: Vec<GrantTarget>) -> Self {
        self.allowed_trigger_targets = targets;
        self
    }

    /// Restricts which emit targets this manager may target in flow actions.
    pub fn with_emit_targets(mut self, targets: Vec<GrantTarget>) -> Self {
        self.allowed_emit_targets = targets;
        self
    }

    /// Explicitly permits tainted or LLM-derived requests from this manager (all outputs
    /// emitted by installed flows will still inherit the installer's provenance monotonically).
    pub fn with_allow_tainted_or_llm(mut self, allow: bool) -> Self {
        self.allow_tainted_or_llm = allow;
        self
    }
}

/// Request payload for `flow.upsert.request@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowUpsertRequest {
    pub spec: FlowSpec,
}

/// Response payload for `flow.upsert.response@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowUpsertResponse {
    pub ok: bool,
    pub id: String,
    pub replaced: bool,
    pub active_flows: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Request payload for `flow.remove.request@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowRemoveRequest {
    pub id: String,
}

/// Response payload for `flow.remove.response@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowRemoveResponse {
    pub ok: bool,
    pub id: String,
    pub removed: bool,
    pub active_flows: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Request payload for `flow.list.request@1`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FlowListRequest {}

/// Response payload for `flow.list.response@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowListResponse {
    pub ok: bool,
    pub flows: Vec<FlowSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
