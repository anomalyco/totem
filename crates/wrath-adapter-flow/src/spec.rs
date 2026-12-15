//! Declarative, serializable data definitions for Flows, predicates, transforms,
//! emit actions, authorization policies, and dynamic flow management schemas.

use serde::{Deserialize, Serialize};
use serde_json::json;
use wrath_adapter_sdk::wrath_core::{
    DeliveryClass, GrantTarget, Origin, Path, PrincipalId, RouteFilter, SafetyClass, Schema,
    SchemaName, MAX_REQUEST_DEADLINE_MS,
};

pub use crate::conditions::StateCondition;
use crate::script::{validate_script, ExecutionMode, ScriptStep};

/// Management request/response schema names owned by the Flow Engine Adapter.
pub const FLOW_UPSERT_REQUEST_SCHEMA: &str = "flow.upsert.request@1";
pub const FLOW_UPSERT_RESPONSE_SCHEMA: &str = "flow.upsert.response@1";
pub const FLOW_REMOVE_REQUEST_SCHEMA: &str = "flow.remove.request@1";
pub const FLOW_REMOVE_RESPONSE_SCHEMA: &str = "flow.remove.response@1";
pub const FLOW_LIST_REQUEST_SCHEMA: &str = "flow.list.request@1";
pub const FLOW_LIST_RESPONSE_SCHEMA: &str = "flow.list.response@1";
/// Fact emitted on the adapter's own path whenever a multi-step Script run finishes.
pub const FLOW_SCRIPT_RUN_SCHEMA: &str = "flow.script.run@1";
/// Request to run a flow's actions now, without waiting for its trigger.
pub const FLOW_RUN_REQUEST_SCHEMA: &str = "flow.run.request@1";
pub const FLOW_RUN_RESPONSE_SCHEMA: &str = "flow.run.response@1";

/// Minimum allowed debounce window in milliseconds.
pub const MIN_DEBOUNCE_WINDOW_MS: u64 = 1;

/// Maximum allowed debounce window in milliseconds (1 hour).
pub const MAX_DEBOUNCE_WINDOW_MS: u64 = 3_600_000;

/// Minimum allowed hold duration in milliseconds.
pub const MIN_HOLD_DURATION_MS: u64 = 1;

/// Maximum allowed hold duration in milliseconds (24 hours).
pub const MAX_HOLD_DURATION_MS: u64 = 86_400_000;

/// Maximum absolute fixed timezone offset in minutes (±14 hours).
pub const MAX_TZ_OFFSET_MINUTES: i32 = 840;

/// Minimum allowed request deadline in milliseconds.
pub const MIN_FLOW_REQUEST_DEADLINE_MS: u64 = 1;

/// Maximum allowed request deadline in milliseconds (aligned with `wrath-core`).
pub const MAX_FLOW_REQUEST_DEADLINE_MS: u64 = MAX_REQUEST_DEADLINE_MS;

/// Maximum number of transform steps permitted in a single `Pipeline`.
pub const MAX_PIPELINE_STEPS: usize = 32;

/// Maximum number of emit actions permitted in a single `FlowSpec`.
pub const MAX_EMIT_ACTIONS: usize = 64;

/// Longest routine name, in characters.
pub const MAX_FLOW_NAME_CHARS: usize = 80;

/// Maximum number of filter predicates permitted in a single `FlowSpec`.
pub const MAX_FILTER_PREDICATES: usize = 64;

/// Maximum number of state conditions permitted in a single `FlowSpec`.
pub const MAX_FLOW_CONDITIONS: usize = 16;

/// Largest window, either side of the event, a `timestamp_ahead` predicate may look (2 days).
pub const MAX_TIMESTAMP_AHEAD_MS: u64 = 172_800_000;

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

pub fn flow_script_run_schema_name() -> SchemaName {
    SchemaName::parse(FLOW_SCRIPT_RUN_SCHEMA).expect("static schema valid")
}

pub fn flow_run_request_schema_name() -> SchemaName {
    SchemaName::parse(FLOW_RUN_REQUEST_SCHEMA).expect("static schema valid")
}

pub fn flow_run_response_schema_name() -> SchemaName {
    SchemaName::parse(FLOW_RUN_RESPONSE_SCHEMA).expect("static schema valid")
}

/// Returns all schema descriptors registered by the Flow Engine Adapter.
///
/// This covers Flow management (`flow.*`), Scene management (`scene.*`) and the
/// dry-run simulator (`flow.simulate.*`): every one of them is a versioned schema
/// registered on the bus, never a private endpoint only one client can use.
pub fn flow_management_schemas() -> Vec<Schema> {
    let mut schemas = vec![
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
        Schema::new(
            flow_run_request_schema_name(),
            json!({ "type": "object", "required": ["id"] }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description(
            "Request to run an installed flow's actions now, optionally only when its conditions hold",
        ),
        Schema::new(
            flow_run_response_schema_name(),
            json!({ "type": "object", "required": ["ok", "id", "ran"] }),
        )
        .with_description("Confirmation response for flow.run.request@1"),
    ];
    schemas.push(
        Schema::new(
            flow_script_run_schema_name(),
            json!({ "type": "object", "required": ["flow_id", "status"] }),
        )
        .with_description("Observability fact describing one finished multi-step Script run"),
    );
    schemas.push(crate::timing::routine_run_schema());
    schemas.push(crate::protected::routine_asks_schema());
    schemas.extend(crate::scene::scene_management_schemas());
    schemas.extend(crate::simulate::simulation_schemas());
    schemas.extend(crate::proposal::schemas());
    schemas.extend(crate::toggle::device_toggle_schemas());
    schemas
}

fn default_enabled() -> bool {
    true
}

fn default_request_deadline_ms() -> u64 {
    5_000
}

/// Subscription route triggering a Flow.
#[derive(utoipa::ToSchema, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerRoute {
    pub filter: RouteFilter,
    #[serde(default)]
    pub delivery: DeliveryClass,
    /// How overlapping multi-step Script runs are handled (defaults to `Single`).
    #[serde(default)]
    pub execution_mode: ExecutionMode,
}

impl TriggerRoute {
    pub fn new(filter: RouteFilter) -> Self {
        Self {
            filter,
            delivery: DeliveryClass::Latest { capacity: 64 },
            execution_mode: ExecutionMode::Single,
        }
    }

    pub fn with_delivery(mut self, delivery: DeliveryClass) -> Self {
        self.delivery = delivery;
        self
    }

    /// Declares how this Flow handles a trigger arriving while a Script run is in flight.
    pub fn with_execution_mode(mut self, execution_mode: ExecutionMode) -> Self {
        self.execution_mode = execution_mode;
        self
    }
}

/// Event kind selector used in [`FilterPredicate::EventKindIs`].
#[derive(utoipa::ToSchema, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKindMatch {
    Fact,
    Request,
    Response,
    Rejection,
}

/// Timezone interpretation for [`FilterPredicate::TimeOfDay`].
#[derive(utoipa::ToSchema, Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TimeZoneSpec {
    /// Interpret time-of-day in UTC.
    #[default]
    Utc,
    /// Interpret time-of-day using the host's local timezone.
    Local,
    /// Interpret time-of-day using a fixed offset from UTC in minutes (e.g. `-300` for UTC-5).
    FixedOffset { offset_minutes: i32 },
}

/// A day of the week for [`FilterPredicate::DayOfWeek`].
#[derive(utoipa::ToSchema, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DayOfWeek {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl DayOfWeek {
    /// Every day, Monday first.
    pub const ALL: [DayOfWeek; 7] = [
        Self::Mon,
        Self::Tue,
        Self::Wed,
        Self::Thu,
        Self::Fri,
        Self::Sat,
        Self::Sun,
    ];

    /// The day for a `chrono` weekday.
    pub fn from_chrono(day: chrono::Weekday) -> Self {
        match day {
            chrono::Weekday::Mon => Self::Mon,
            chrono::Weekday::Tue => Self::Tue,
            chrono::Weekday::Wed => Self::Wed,
            chrono::Weekday::Thu => Self::Thu,
            chrono::Weekday::Fri => Self::Fri,
            chrono::Weekday::Sat => Self::Sat,
            chrono::Weekday::Sun => Self::Sun,
        }
    }
}

/// Data-driven predicate evaluated purely over an incoming `Event`.
#[derive(utoipa::ToSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    /// Event timestamp matches a time-of-day schedule (`hour:minute`, optional exclusive
    /// end boundary `end_hour:end_minute` supporting overnight wrap, optional timezone,
    /// and optional payload RFC 3339 timestamp pointer).
    ///
    /// When `timestamp_pointer` is omitted, checks `payload.emitted_at` (used by `clock.tick@1`)
    /// if present as a valid RFC 3339 string, otherwise falls back to `event.timestamp`.
    TimeOfDay {
        /// Start (or exact) hour in `0..=23`.
        hour: u8,
        /// Start (or exact) minute in `0..=59`.
        minute: u8,
        /// Optional exclusive end hour in `0..=23` for a range window.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        end_hour: Option<u8>,
        /// Optional exclusive end minute in `0..=59` for a range window.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        end_minute: Option<u8>,
        /// Timezone used to interpret wall-clock hour/minute (`Utc`, `Local`, or `FixedOffset`).
        #[serde(default)]
        timezone: TimeZoneSpec,
        /// Optional JSON pointer or dot-path in `event.payload` holding an RFC 3339 timestamp.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timestamp_pointer: Option<String>,
    },
    /// Event timestamp falls on one of `days` (read the same way as [`Self::TimeOfDay`]).
    DayOfWeek {
        days: Vec<DayOfWeek>,
        #[serde(default)]
        timezone: TimeZoneSpec,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timestamp_pointer: Option<String>,
    },
    /// The RFC 3339 timestamp at `pointer` lies between `from_ms` (inclusive) and `to_ms`
    /// (exclusive) after the event's own time, e.g. a forecast crossing that is about to
    /// happen. The event's time is read the same way as [`Self::TimeOfDay`].
    TimestampAhead {
        pointer: String,
        from_ms: i64,
        to_ms: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timestamp_pointer: Option<String>,
    },
    /// Logical negation of a nested predicate.
    Not { #[schema(no_recursion)] predicate: Box<FilterPredicate> },
    /// Logical OR across nested predicates.
    Any { #[schema(no_recursion)] predicates: Vec<FilterPredicate> },
    /// Logical AND across nested predicates.
    All { #[schema(no_recursion)] predicates: Vec<FilterPredicate> },
}

impl FilterPredicate {
    /// Matches an exact `hour:minute` in UTC (e.g. `22:00` matches `22:00:00..=22:00:59Z`).
    pub fn at_time_utc(hour: u8, minute: u8) -> Self {
        Self::TimeOfDay {
            hour,
            minute,
            end_hour: None,
            end_minute: None,
            timezone: TimeZoneSpec::Utc,
            timestamp_pointer: None,
        }
    }

    /// Matches an exact `hour:minute` in the host's local timezone.
    pub fn at_time_local(hour: u8, minute: u8) -> Self {
        Self::TimeOfDay {
            hour,
            minute,
            end_hour: None,
            end_minute: None,
            timezone: TimeZoneSpec::Local,
            timestamp_pointer: None,
        }
    }

    /// Matches an exact `hour:minute` at a fixed UTC offset in minutes (e.g. `-300` for UTC-5).
    pub fn at_time_offset(hour: u8, minute: u8, offset_minutes: i32) -> Self {
        Self::TimeOfDay {
            hour,
            minute,
            end_hour: None,
            end_minute: None,
            timezone: TimeZoneSpec::FixedOffset { offset_minutes },
            timestamp_pointer: None,
        }
    }

    /// Matches a `[start, end)` wall-clock window (supporting overnight wrap past midnight).
    pub fn time_window(
        start_hour: u8,
        start_minute: u8,
        end_hour: u8,
        end_minute: u8,
        timezone: TimeZoneSpec,
    ) -> Self {
        Self::TimeOfDay {
            hour: start_hour,
            minute: start_minute,
            end_hour: Some(end_hour),
            end_minute: Some(end_minute),
            timezone,
            timestamp_pointer: None,
        }
    }
}

/// Transformation operation applied to a single field in [`TransformSpec::Map`].
#[derive(utoipa::ToSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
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
#[derive(utoipa::ToSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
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
#[derive(utoipa::ToSchema, Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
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
#[derive(utoipa::ToSchema, Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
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
    /// Emits only after `predicate` remains continuously true for `duration_ms` per key
    /// (defaulting to `event.thing_id`), cancelling the timer immediately if an event
    /// arrives where `predicate` evaluates `false`.
    Hold {
        predicate: Box<FilterPredicate>,
        duration_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_pointer: Option<String>,
        /// When `false` (default), fires once per false->true hold cycle until `predicate`
        /// transitions back to `false`. When `true`, re-arms on subsequent `true` events.
        #[serde(default)]
        retrigger: bool,
    },
    /// Chains multiple transforms sequentially.
    Pipeline { #[schema(no_recursion)] steps: Vec<TransformSpec> },
    /// Runs a bounded multi-step Script (`Delay`, `WaitForEvent`, `Condition`,
    /// `Parallel`, `Retry`, `EmitRequest`, `EmitFact`) before the Flow's terminal
    /// `emit_actions` run. Every Script emission preserves the trigger's causality
    /// and monotonically merges provenance.
    Script { steps: Vec<ScriptStep> },
}

/// Output action emitted by a Flow when triggered and transformed.
///
/// Target Thing identity is ALWAYS resolved authoritatively from `target_path` at
/// emit time (never caller-supplied `ThingId`), and unresolved paths are skipped.
#[derive(utoipa::ToSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    /// Submits a derived correlated `Request` event onto the bus.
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

/// How a flow combines its state checks. An empty list always passes.
#[derive(utoipa::ToSchema, Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionMode {
    #[default]
    All,
    Any,
}

impl ConditionMode {
    pub fn is_all(&self) -> bool {
        *self == Self::All
    }
}

/// Serializable declarative Flow definition.
#[derive(utoipa::ToSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowSpec {
    pub id: String,
    /// The name a person gave the routine, as they typed it ("Anna's lamp"). Routines saved
    /// before names were stored have none; their name is read from the id as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub trigger_route: TriggerRoute,
    #[serde(default)]
    pub filter_predicates: Vec<FilterPredicate>,
    #[serde(default)]
    pub transform: TransformSpec,
    /// Checks on the home's current state (the sun, other devices, the time) made when the
    /// flow is about to run its actions, after the trigger and any hold have fired. A missing
    /// reading cannot satisfy a condition.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<StateCondition>,
    #[serde(default, skip_serializing_if = "ConditionMode::is_all")]
    pub condition_mode: ConditionMode,
    #[serde(default)]
    pub emit_actions: Vec<EmitAction>,
}

impl FlowSpec {
    /// Self-contained JSON Schema, generated from the same types the engine reads.
    /// Runtime constraints and current device access are checked by simulation.
    pub fn authoring_guide() -> serde_json::Value {
        use utoipa::{PartialSchema, ToSchema};
        let mut definitions = Vec::new();
        Self::schemas(&mut definitions);
        let mut schema = json!(Self::schema());
        schema["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
        schema["components"] = json!({"schemas": definitions.into_iter().collect::<std::collections::BTreeMap<_,_>>()});
        let example = |id: &str, source: &str, input: &str, predicate, conditions, output: &str, payload| {
            json!({
                "id":id,
                "trigger_route":{"filter":{
                    "target":{"kind":"exact_path","value":source},
                    "schema":{"kind":"exact","value":input},
                    "include_retained":false
                }},
                "filter_predicates":[predicate],
                "conditions":conditions,
                "emit_actions":[{"kind":"emit_request","target_path":"/home/hall/lamp",
                    "schema":output,"payload_override":payload}]
            })
        };
        json!({
            "schema":schema,
            "guidance":"Use visible paths and exact schemas. Replace sample paths and simulate before proposing. The hub checks permissions, limits and current targets.",
            "examples":[
                example("motion-light","/home/hall/motion","motion@1",
                    json!({"op":"field_equals","pointer":"/detected","value":true}),
                    json!([]),"switch@1",json!({"on":true})),
                example("door-after-dark","/home/hall/door","contact@1",
                    json!({"op":"field_equals","pointer":"/open","value":true}),
                    json!([{"kind":"sun","daytime":false}]),"switch@1",json!({"on":true})),
                example("night-dim","/home/hall/motion","motion@1",
                    json!({"op":"field_equals","pointer":"/detected","value":true}),
                    json!([{"kind":"time","predicate":{"op":"time_of_day","hour":22,"minute":0,
                        "end_hour":6,"end_minute":0,"timezone":{"kind":"local"}}}]),
                    "brightness@1",json!({"level":0.15})),
                example("morning-off","/adapters/clock/minute","clock.tick@1",
                    json!({"op":"time_of_day","hour":8,"minute":0,"timezone":{"kind":"local"}}),
                    json!([]),"switch@1",json!({"on":false})),
                example("porch-welcome","/home/porch/light","switch@1",
                    json!({"op":"field_equals","pointer":"/on","value":true}),
                    json!([{"kind":"state","path":"/home/hall/door","schema":"contact@1",
                        "predicate":{"op":"field_equals","pointer":"/open","value":true}}]),
                    "color_temp@1",json!({"kelvin":2700}))
            ]
        })
    }

    /// Validates structural invariants and resource bounds on a `FlowSpec`.
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() {
            return Err("flow id must be non-empty".to_string());
        }
        if let Some(name) = &self.name {
            if name.trim().is_empty() {
                return Err(format!("flow '{}' name must not be blank", self.id));
            }
            if name.chars().count() > MAX_FLOW_NAME_CHARS {
                return Err(format!(
                    "flow '{}' name is longer than {MAX_FLOW_NAME_CHARS} characters",
                    self.id
                ));
            }
            if name.chars().any(char::is_control) {
                return Err(format!("flow '{}' name has control characters", self.id));
            }
        }
        if self.emit_actions.is_empty() && !transform_script_acts(&self.transform) {
            return Err(format!(
                "flow '{}' must declare at least one emit action or a script that acts",
                self.id
            ));
        }
        if self.conditions.len() > MAX_FLOW_CONDITIONS {
            return Err(format!(
                "flow '{}' exceeds max conditions ({MAX_FLOW_CONDITIONS})",
                self.id
            ));
        }
        for condition in &self.conditions {
            condition
                .validate()
                .map_err(|msg| format!("flow '{}': {msg}", self.id))?;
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
        for pred in &self.filter_predicates {
            validate_predicate(pred, 0)?;
        }
        self.trigger_route
            .execution_mode
            .validate()
            .map_err(|msg| format!("flow '{}': {msg}", self.id))?;
        validate_transform(&self.transform, 0)?;
        validate_script_placement(&self.transform, true, &mut 0)?;
        Ok(())
    }
}

/// Public wrapper around the recursive predicate validator (used by Script steps).
pub fn validate_predicate_public(pred: &FilterPredicate) -> Result<(), String> {
    validate_predicate(pred, 0)
}

/// Returns `true` when `spec`'s transform pipeline contains a multi-step Script.
pub fn flow_has_script(spec: &FlowSpec) -> bool {
    transform_has_script(&spec.transform)
}

/// Collects every emission target path declared by Script steps anywhere in `spec`'s
/// transform pipeline, so manager policies cover Script targets exactly like
/// `emit_actions` targets.
pub fn collect_script_paths(spec: &FlowSpec, out: &mut Vec<Path>) {
    collect_transform_script_paths(&spec.transform, out);
}

/// Collects the target selector of every `WaitForEvent` step in `spec`'s transform
/// pipeline, so a scoped manager cannot observe events outside its trigger policy.
pub fn collect_script_wait_targets(spec: &FlowSpec, out: &mut Vec<GrantTarget>) {
    collect_transform_wait_targets(&spec.transform, out);
}

fn collect_transform_wait_targets(spec: &TransformSpec, out: &mut Vec<GrantTarget>) {
    match spec {
        TransformSpec::Script { steps } => crate::script::collect_wait_targets(steps, out),
        TransformSpec::Pipeline { steps } => {
            for step in steps {
                collect_transform_wait_targets(step, out);
            }
        }
        _ => {}
    }
}

/// At most one Script per transform, and it must be the final step of every pipeline
/// that contains it: a Script's own steps and the flow's `emit_actions` run after it.
fn validate_script_placement(
    spec: &TransformSpec,
    is_last: bool,
    seen: &mut usize,
) -> Result<(), String> {
    match spec {
        TransformSpec::Script { .. } => {
            *seen = seen.saturating_add(1);
            if *seen > 1 {
                return Err("a flow transform may declare at most one script".to_string());
            }
            if !is_last {
                return Err(
                    "a script step must be the final step of every pipeline that contains it"
                        .to_string(),
                );
            }
            Ok(())
        }
        TransformSpec::Pipeline { steps } => {
            for (idx, step) in steps.iter().enumerate() {
                let step_is_last = is_last && idx + 1 == steps.len();
                validate_script_placement(step, step_is_last, seen)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn collect_transform_script_paths(spec: &TransformSpec, out: &mut Vec<Path>) {
    match spec {
        TransformSpec::Script { steps } => crate::script::collect_target_paths(steps, out),
        TransformSpec::Pipeline { steps } => {
            for step in steps {
                collect_transform_script_paths(step, out);
            }
        }
        _ => {}
    }
}

/// `true` when the transform's Script contains a step that does something (a request, a
/// fact or a scene), so the flow acts even without `emit_actions`.
fn transform_script_acts(spec: &TransformSpec) -> bool {
    match spec {
        TransformSpec::Script { steps } => crate::script::steps_act(steps),
        TransformSpec::Pipeline { steps } => steps.iter().any(transform_script_acts),
        _ => false,
    }
}

/// The steps of the flow's Script, if it has one (it is always the last transform step).
pub fn flow_script_steps(spec: &FlowSpec) -> Option<&[ScriptStep]> {
    fn find(spec: &TransformSpec) -> Option<&[ScriptStep]> {
        match spec {
            TransformSpec::Script { steps } => Some(steps),
            TransformSpec::Pipeline { steps } => steps.iter().find_map(find),
            _ => None,
        }
    }
    find(&spec.transform)
}

fn transform_has_script(spec: &TransformSpec) -> bool {
    match spec {
        TransformSpec::Script { .. } => true,
        TransformSpec::Pipeline { steps } => steps.iter().any(transform_has_script),
        _ => false,
    }
}

fn validate_predicate(pred: &FilterPredicate, depth: usize) -> Result<(), String> {
    if depth > 16 {
        return Err("filter predicate nesting exceeds maximum depth (16)".to_string());
    }
    match pred {
        FilterPredicate::TimeOfDay {
            hour,
            minute,
            end_hour,
            end_minute,
            timezone,
            ..
        } => {
            if *hour > 23 {
                return Err(format!("time_of_day hour ({hour}) must be in 0..=23"));
            }
            if *minute > 59 {
                return Err(format!("time_of_day minute ({minute}) must be in 0..=59"));
            }
            match (end_hour, end_minute) {
                (Some(eh), Some(em)) => {
                    if *eh > 23 {
                        return Err(format!("time_of_day end_hour ({eh}) must be in 0..=23"));
                    }
                    if *em > 59 {
                        return Err(format!("time_of_day end_minute ({em}) must be in 0..=59"));
                    }
                }
                (None, None) => {}
                _ => {
                    return Err(
                        "time_of_day end_hour and end_minute must either both be set or both omitted"
                            .to_string(),
                    );
                }
            }
            validate_timezone(timezone, "time_of_day")
        }
        FilterPredicate::DayOfWeek { days, timezone, .. } => {
            if days.is_empty() || days.len() > 7 {
                return Err("day_of_week days must list between 1 and 7 days".to_string());
            }
            validate_timezone(timezone, "day_of_week")
        }
        FilterPredicate::TimestampAhead { from_ms, to_ms, .. } => {
            if from_ms >= to_ms {
                return Err(format!(
                    "timestamp_ahead from_ms ({from_ms}) must be less than to_ms ({to_ms})"
                ));
            }
            if from_ms.unsigned_abs() > MAX_TIMESTAMP_AHEAD_MS
                || to_ms.unsigned_abs() > MAX_TIMESTAMP_AHEAD_MS
            {
                return Err(format!(
                    "timestamp_ahead bounds must be within {MAX_TIMESTAMP_AHEAD_MS} ms"
                ));
            }
            Ok(())
        }
        FilterPredicate::Not { predicate } => validate_predicate(predicate, depth + 1),
        FilterPredicate::Any { predicates } | FilterPredicate::All { predicates } => {
            for p in predicates {
                validate_predicate(p, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_timezone(timezone: &TimeZoneSpec, op: &str) -> Result<(), String> {
    if let TimeZoneSpec::FixedOffset { offset_minutes } = timezone {
        if !(-MAX_TZ_OFFSET_MINUTES..=MAX_TZ_OFFSET_MINUTES).contains(offset_minutes) {
            return Err(format!(
                "{op} timezone offset_minutes ({offset_minutes}) must be within [-{MAX_TZ_OFFSET_MINUTES}, {MAX_TZ_OFFSET_MINUTES}]"
            ));
        }
    }
    Ok(())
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
        TransformSpec::Hold {
            predicate,
            duration_ms,
            ..
        } => {
            if *duration_ms < MIN_HOLD_DURATION_MS || *duration_ms > MAX_HOLD_DURATION_MS {
                return Err(format!(
                    "hold duration_ms ({duration_ms}) must be within [{MIN_HOLD_DURATION_MS}, {MAX_HOLD_DURATION_MS}]"
                ));
            }
            validate_predicate(predicate, 0)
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
        TransformSpec::Script { steps } => validate_script(steps),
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
    /// The routine was running when it was removed (waiting between its steps): the steps it
    /// had not done yet will not be done.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cut_short: bool,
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
    /// Each routine's last run, by id: how it went, in words. A routine that has not been due
    /// since the hub started has none.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub runs: std::collections::BTreeMap<String, crate::timing::RoutineRun>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Request payload for `flow.run.request@1`: run the flow's actions now.
///
/// The trigger and any hold are skipped. The flow's `conditions` are checked only when
/// `check_conditions` is set. The actions run exactly as a triggered run would: as the
/// engine's own principal, with the installer's provenance and the provenance of this
/// request merged into every request they send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowRunRequest {
    pub id: String,
    #[serde(default)]
    pub check_conditions: bool,
}

/// Why a `flow.run.request@1` did not run the flow's actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum FlowNotRun {
    /// Condition number `condition` (0-based) did not hold.
    ConditionNotMet { condition: usize },
    /// The hub has no reading to tell whether condition number `condition` (0-based) holds:
    /// no sun report, or no report from the device it reads.
    ReadingMissing { condition: usize },
    /// An earlier run of this flow is still going and its execution mode drops new runs.
    AlreadyRunning,
}

/// Response payload for `flow.run.response@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowRunResponse {
    pub ok: bool,
    pub id: String,
    /// `true` when the actions were started.
    pub ran: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_run: Option<FlowNotRun>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
