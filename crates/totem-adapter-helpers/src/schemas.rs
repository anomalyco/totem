//! Versioned Totem Schemas and typed payloads for Helpers, Virtual Groups and Derived Sensors.
//!
//! Every schema here is `SafetyClass::Standard`: helpers hold state and aggregate observations,
//! they never actuate safety-critical hardware. Groups fan Requests out to members, and the
//! member Thing's own grants and `SafetyClass` still apply, so a group can never widen a
//! member's protection.
//!
//! Payload structs are the single source of truth for both directions: a helper emits its
//! state struct as a retained `Fact` and accepts its `*.request@1` struct as a validated
//! `Request`. Request payloads are `deny_unknown_fields` so a typo can never be silently
//! ignored as a no-op.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

// ---------------------------------------------------------------------------
// Schema names
// ---------------------------------------------------------------------------

/// Canonical schema name for `helper.boolean@1` (retained input-boolean state).
pub fn helper_boolean() -> SchemaName {
    SchemaName::parse("helper.boolean@1").expect("static schema valid")
}

/// Canonical schema name for `switch.toggle.request@1`: flip a switch where its state is held.
///
/// A person or a routine asking to toggle must never read the state and then send "on" or
/// "off": two toggles arriving together would both read the same state and one flip would
/// be lost. This Request carries no value; the switch decides from what it holds, one
/// Request at a time, and answers with the state it left.
pub fn switch_toggle_request() -> SchemaName {
    SchemaName::parse("switch.toggle.request@1").expect("static schema valid")
}

/// Canonical schema name for `helper.number@1` (retained bounded numeric state).
pub fn helper_number() -> SchemaName {
    SchemaName::parse("helper.number@1").expect("static schema valid")
}

/// Canonical schema name for `helper.number.request@1` (validated set/increment/decrement).
pub fn helper_number_request() -> SchemaName {
    SchemaName::parse("helper.number.request@1").expect("static schema valid")
}

/// Canonical schema name for `helper.select@1` (retained allowlisted option state).
pub fn helper_select() -> SchemaName {
    SchemaName::parse("helper.select@1").expect("static schema valid")
}

/// Canonical schema name for `helper.select.request@1` (validated select/next/previous).
pub fn helper_select_request() -> SchemaName {
    SchemaName::parse("helper.select.request@1").expect("static schema valid")
}

/// Canonical schema name for `helper.counter@1` (retained bounded counter state).
pub fn helper_counter() -> SchemaName {
    SchemaName::parse("helper.counter@1").expect("static schema valid")
}

/// Canonical schema name for `helper.counter.request@1` (validated increment/decrement/reset).
pub fn helper_counter_request() -> SchemaName {
    SchemaName::parse("helper.counter.request@1").expect("static schema valid")
}

/// Canonical schema name for `helper.timer@1` (retained timer phase and remaining time).
pub fn helper_timer() -> SchemaName {
    SchemaName::parse("helper.timer@1").expect("static schema valid")
}

/// Canonical schema name for `helper.timer.request@1` (validated start/pause/resume/cancel/finish).
pub fn helper_timer_request() -> SchemaName {
    SchemaName::parse("helper.timer.request@1").expect("static schema valid")
}

/// Canonical schema name for `timer.finished@1` (non-retained Fact that Flows trigger on).
pub fn timer_finished() -> SchemaName {
    SchemaName::parse("timer.finished@1").expect("static schema valid")
}

/// Canonical schema name for `group.light@1` (retained aggregate of member lights).
pub fn group_light() -> SchemaName {
    SchemaName::parse("group.light@1").expect("static schema valid")
}

/// Canonical schema name for `group.switch@1` (retained aggregate of member switches).
pub fn group_switch() -> SchemaName {
    SchemaName::parse("group.switch@1").expect("static schema valid")
}

/// Canonical schema name for `group.binary_sensor@1` (retained aggregate of member sensors).
pub fn group_binary_sensor() -> SchemaName {
    SchemaName::parse("group.binary_sensor@1").expect("static schema valid")
}

/// Canonical schema name for `utility.meter@1` (retained per-cycle accumulated total).
pub fn utility_meter() -> SchemaName {
    SchemaName::parse("utility.meter@1").expect("static schema valid")
}

/// Canonical schema name for `utility.meter.request@1` (validated cycle reset).
pub fn utility_meter_request() -> SchemaName {
    SchemaName::parse("utility.meter.request@1").expect("static schema valid")
}

/// Canonical schema name for `derived.aggregate@1` (retained min/max/mean/sum over sources).
pub fn derived_aggregate() -> SchemaName {
    SchemaName::parse("derived.aggregate@1").expect("static schema valid")
}

/// Canonical schema name for `helper.proxy.repoint@1` (live repointing of a proxy's target).
pub fn helper_proxy_repoint() -> SchemaName {
    SchemaName::parse("helper.proxy.repoint@1").expect("static schema valid")
}

/// Schema name for `energy.kwh@1`, a utility meter source; shared, see
/// [`totem_adapter_sdk::schemas::energy_kwh_schema`].
pub fn energy_kwh() -> SchemaName {
    totem_adapter_sdk::schemas::energy_kwh()
}

/// Schema name for `power.watts@1`, a utility meter source; shared, see
/// [`totem_adapter_sdk::schemas::power_watts_schema`].
pub fn power_watts() -> SchemaName {
    totem_adapter_sdk::schemas::power_watts()
}

// ---------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------

/// Descriptor for `helper.boolean@1` (retained, `SafetyClass::Standard`).
pub fn helper_boolean_schema() -> Schema {
    Schema::new(
        helper_boolean(),
        json!({
            "type": "object",
            "required": ["on"],
            "properties": { "on": { "type": "boolean" } }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained user-held boolean state, switch@1 compatible")
}

/// Descriptor for `switch.toggle.request@1` (a Request with no fields, `SafetyClass::Standard`).
pub fn switch_toggle_request_schema() -> Schema {
    Schema::new(
        switch_toggle_request(),
        json!({ "type": "object", "additionalProperties": false }),
    )
    .with_safety(SafetyClass::Standard)
    .with_description("Flip a switch where its state is held; answers with the state it left")
}

/// Descriptor for `helper.number@1` (retained, `SafetyClass::Standard`).
pub fn helper_number_schema() -> Schema {
    Schema::new(
        helper_number(),
        json!({
            "type": "object",
            "required": ["value", "min", "max", "step"],
            "properties": {
                "value": { "type": "number" },
                "min": { "type": "number" },
                "max": { "type": "number" },
                "step": { "type": "number", "exclusiveMinimum": 0.0 },
                "unit": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained bounded numeric state with step and optional unit")
}

/// Descriptor for `helper.number.request@1` (non-retained, `SafetyClass::Standard`).
pub fn helper_number_request_schema() -> Schema {
    Schema::new(
        helper_number_request(),
        json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": { "type": "string", "enum": ["set", "increment", "decrement"] },
                "value": {
                    "type": "number",
                    "description": "Only with set: the new value, within the number's range. Increment and decrement move by the number's own step and refuse a value."
                }
            }
        }),
    )
    .with_safety(SafetyClass::Standard)
    .with_description("Validated request to set or step a helper.number@1 value")
}

/// Descriptor for `helper.select@1` (retained, `SafetyClass::Standard`).
pub fn helper_select_schema() -> Schema {
    Schema::new(
        helper_select(),
        json!({
            "type": "object",
            "required": ["option", "options"],
            "properties": {
                "option": { "type": "string" },
                "options": { "type": "array", "items": { "type": "string" } }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained selected option plus the strict allowlist it came from")
}

/// Descriptor for `helper.select.request@1` (non-retained, `SafetyClass::Standard`).
pub fn helper_select_request_schema() -> Schema {
    Schema::new(
        helper_select_request(),
        json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": { "type": "string", "enum": ["select", "next", "previous"] },
                "option": { "type": "string" }
            }
        }),
    )
    .with_safety(SafetyClass::Standard)
    .with_description("Validated request to select an allowlisted option or cycle the allowlist")
}

/// Descriptor for `helper.counter@1` (retained, `SafetyClass::Standard`).
pub fn helper_counter_schema() -> Schema {
    Schema::new(
        helper_counter(),
        json!({
            "type": "object",
            "required": ["value", "step"],
            "properties": {
                "value": { "type": "integer" },
                "step": { "type": "integer", "minimum": 1 },
                "min": { "type": "integer" },
                "max": { "type": "integer" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained integer counter state with optional bounds")
}

/// Descriptor for `helper.counter.request@1` (non-retained, `SafetyClass::Standard`).
pub fn helper_counter_request_schema() -> Schema {
    Schema::new(
        helper_counter_request(),
        json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": { "type": "string", "enum": ["increment", "decrement", "reset"] },
                "step": { "type": "integer", "minimum": 1 }
            }
        }),
    )
    .with_safety(SafetyClass::Standard)
    .with_description("Validated request to increment, decrement or reset a helper.counter@1")
}

/// Descriptor for `helper.timer@1` (retained, `SafetyClass::Standard`).
pub fn helper_timer_schema() -> Schema {
    Schema::new(
        helper_timer(),
        json!({
            "type": "object",
            "required": ["state", "duration_secs", "remaining_secs", "elapsed_secs"],
            "properties": {
                "state": { "type": "string", "enum": ["idle", "active", "paused"] },
                "duration_secs": { "type": "number", "minimum": 0.0 },
                "remaining_secs": { "type": "number", "minimum": 0.0 },
                "elapsed_secs": { "type": "number", "minimum": 0.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained timer phase with total, remaining and elapsed seconds")
}

/// Descriptor for `helper.timer.request@1` (non-retained, `SafetyClass::Standard`).
pub fn helper_timer_request_schema() -> Schema {
    Schema::new(
        helper_timer_request(),
        json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["start", "pause", "resume", "cancel", "finish"]
                },
                "duration_secs": { "type": "number", "exclusiveMinimum": 0.0 }
            }
        }),
    )
    .with_safety(SafetyClass::Standard)
    .with_description("Validated request to drive a helper.timer@1 through its lifecycle")
}

/// Descriptor for `timer.finished@1` (non-retained, `SafetyClass::Standard`).
pub fn timer_finished_schema() -> Schema {
    Schema::new(
        timer_finished(),
        json!({
            "type": "object",
            "required": ["duration_secs", "elapsed_secs", "finished_at"],
            "properties": {
                "duration_secs": { "type": "number", "minimum": 0.0 },
                "elapsed_secs": { "type": "number", "minimum": 0.0 },
                "finished_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Non-retained Fact emitted once when a helper.timer@1 reaches zero")
}

/// Descriptor for `group.light@1` (retained, `SafetyClass::Standard`).
pub fn group_light_schema() -> Schema {
    Schema::new(
        group_light(),
        json!({
            "type": "object",
            "required": ["any_on", "all_on", "on_count", "member_count", "unknown_count"],
            "properties": {
                "any_on": { "type": "boolean" },
                "all_on": { "type": "boolean" },
                "on_count": { "type": "integer", "minimum": 0 },
                "member_count": { "type": "integer", "minimum": 1 },
                "unknown_count": { "type": "integer", "minimum": 0 },
                "brightness": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained aggregate state of a virtual light group")
}

/// Descriptor for `group.switch@1` (retained, `SafetyClass::Standard`).
pub fn group_switch_schema() -> Schema {
    Schema::new(
        group_switch(),
        json!({
            "type": "object",
            "required": ["any_on", "all_on", "on_count", "member_count", "unknown_count"],
            "properties": {
                "any_on": { "type": "boolean" },
                "all_on": { "type": "boolean" },
                "on_count": { "type": "integer", "minimum": 0 },
                "member_count": { "type": "integer", "minimum": 1 },
                "unknown_count": { "type": "integer", "minimum": 0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained aggregate state of a virtual switch group")
}

/// Descriptor for `group.binary_sensor@1` (retained, `SafetyClass::Standard`).
pub fn group_binary_sensor_schema() -> Schema {
    Schema::new(
        group_binary_sensor(),
        json!({
            "type": "object",
            "required": ["any_on", "all_on", "on_count", "member_count", "unknown_count"],
            "properties": {
                "any_on": { "type": "boolean" },
                "all_on": { "type": "boolean" },
                "on_count": { "type": "integer", "minimum": 0 },
                "member_count": { "type": "integer", "minimum": 1 },
                "unknown_count": { "type": "integer", "minimum": 0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained aggregate state of a virtual binary-sensor group (read-only)")
}

/// Descriptor for `utility.meter@1` (retained, `SafetyClass::Standard`).
pub fn utility_meter_schema() -> Schema {
    Schema::new(
        utility_meter(),
        json!({
            "type": "object",
            "required": [
                "total", "unit", "cycle", "cycle_start", "cycle_end", "resets", "samples"
            ],
            "properties": {
                "total": { "type": "number", "minimum": 0.0 },
                "unit": { "type": "string" },
                "cycle": { "type": "string", "enum": ["daily", "weekly", "monthly"] },
                "cycle_start": { "type": "string", "format": "date-time" },
                "cycle_end": { "type": "string", "format": "date-time" },
                "last_source_value": { "type": "number" },
                "resets": { "type": "integer", "minimum": 0 },
                "samples": { "type": "integer", "minimum": 0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained per-cycle total accumulated from a monotonic source counter")
}

/// Descriptor for `utility.meter.request@1` (non-retained, `SafetyClass::Standard`).
pub fn utility_meter_request_schema() -> Schema {
    Schema::new(
        utility_meter_request(),
        json!({
            "type": "object",
            "required": ["action"],
            "properties": { "action": { "type": "string", "enum": ["reset"] } }
        }),
    )
    .with_safety(SafetyClass::Standard)
    .with_description("Validated request to reset a utility.meter@1 cycle total")
}

/// Descriptor for `derived.aggregate@1` (retained, `SafetyClass::Standard`).
pub fn derived_aggregate_schema() -> Schema {
    Schema::new(
        derived_aggregate(),
        json!({
            "type": "object",
            "required": ["sum", "count", "sources"],
            "properties": {
                "min": { "type": "number" },
                "max": { "type": "number" },
                "mean": { "type": "number" },
                "sum": { "type": "number" },
                "count": { "type": "integer", "minimum": 0 },
                "unit": { "type": "string" },
                "sources": { "type": "object" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained min/max/mean/sum aggregate over a set of numeric sensor Things")
}

/// Descriptor for `helper.proxy.repoint@1` (non-retained, `SafetyClass::Standard`).
pub fn helper_proxy_repoint_schema() -> Schema {
    Schema::new(
        helper_proxy_repoint(),
        json!({
            "type": "object",
            "required": ["target"],
            "additionalProperties": false,
            "properties": {
                "target": { "type": "string" },
                "fallback": { "type": "string" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Validated request to swap a proxy helper's target path at runtime")
}

/// Descriptor for `energy.kwh@1`: the shared one every integration registers, so Helpers
/// and a metering integration such as Shelly run side by side.
pub fn energy_kwh_schema() -> Schema {
    totem_adapter_sdk::schemas::energy_kwh_schema()
}

/// Descriptor for `power.watts@1`: the shared one every integration registers, so Helpers
/// and a metering integration such as Shelly run side by side.
pub fn power_watts_schema() -> Schema {
    totem_adapter_sdk::schemas::power_watts_schema()
}

/// Returns every schema descriptor this adapter registers.
pub fn all_schemas() -> Vec<Schema> {
    vec![
        helper_boolean_schema(),
        switch_toggle_request_schema(),
        helper_number_schema(),
        helper_number_request_schema(),
        helper_select_schema(),
        helper_select_request_schema(),
        helper_counter_schema(),
        helper_counter_request_schema(),
        helper_timer_schema(),
        helper_timer_request_schema(),
        timer_finished_schema(),
        group_light_schema(),
        group_switch_schema(),
        group_binary_sensor_schema(),
        utility_meter_schema(),
        utility_meter_request_schema(),
        derived_aggregate_schema(),
        helper_proxy_repoint_schema(),
        energy_kwh_schema(),
        power_watts_schema(),
    ]
}

// ---------------------------------------------------------------------------
// Typed payloads
// ---------------------------------------------------------------------------

/// Payload for `helper.boolean@1` and for the `switch@1` mirror an input boolean also emits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputBooleanState {
    pub on: bool,
}

impl TypedSchema for InputBooleanState {
    fn schema_name() -> SchemaName {
        helper_boolean()
    }

    fn schema_descriptor() -> Schema {
        helper_boolean_schema()
    }
}

/// Payload for `switch.toggle.request@1`: nothing, so a typo can never be read as a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchToggleRequest {}

/// Payload for `helper.number@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputNumberState {
    pub value: f64,
    pub min: f64,
    pub max: f64,
    pub step: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

impl TypedSchema for InputNumberState {
    fn schema_name() -> SchemaName {
        helper_number()
    }

    fn schema_descriptor() -> Schema {
        helper_number_schema()
    }
}

/// Action accepted by `helper.number.request@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumberAction {
    /// Set an absolute value, validated against `min..=max` and snapped to `step`.
    Set,
    /// Add one `step`, clamped to `max`.
    Increment,
    /// Subtract one `step`, clamped to `min`.
    Decrement,
}

/// Payload for `helper.number.request@1`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputNumberRequest {
    pub action: NumberAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<f64>,
}

impl TypedSchema for InputNumberRequest {
    fn schema_name() -> SchemaName {
        helper_number_request()
    }

    fn schema_descriptor() -> Schema {
        helper_number_request_schema()
    }
}

/// Payload for `helper.select@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputSelectState {
    pub option: String,
    pub options: Vec<String>,
}

impl TypedSchema for InputSelectState {
    fn schema_name() -> SchemaName {
        helper_select()
    }

    fn schema_descriptor() -> Schema {
        helper_select_schema()
    }
}

/// Action accepted by `helper.select.request@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectAction {
    /// Select an option that must appear in the allowlist.
    Select,
    /// Advance to the next allowlisted option, wrapping at the end.
    Next,
    /// Step back to the previous allowlisted option, wrapping at the start.
    Previous,
}

/// Payload for `helper.select.request@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputSelectRequest {
    pub action: SelectAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub option: Option<String>,
}

impl TypedSchema for InputSelectRequest {
    fn schema_name() -> SchemaName {
        helper_select_request()
    }

    fn schema_descriptor() -> Schema {
        helper_select_request_schema()
    }
}

/// Payload for `helper.counter@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CounterState {
    pub value: i64,
    pub step: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
}

impl TypedSchema for CounterState {
    fn schema_name() -> SchemaName {
        helper_counter()
    }

    fn schema_descriptor() -> Schema {
        helper_counter_schema()
    }
}

/// Action accepted by `helper.counter.request@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CounterAction {
    /// Add `step` (or the configured step), clamped to `max`.
    Increment,
    /// Subtract `step` (or the configured step), clamped to `min`.
    Decrement,
    /// Return to the configured initial value.
    Reset,
}

/// Payload for `helper.counter.request@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CounterRequest {
    pub action: CounterAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<i64>,
}

impl TypedSchema for CounterRequest {
    fn schema_name() -> SchemaName {
        helper_counter_request()
    }

    fn schema_descriptor() -> Schema {
        helper_counter_request_schema()
    }
}

/// Lifecycle phase of a timer, as reported in `helper.timer@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimerPhase {
    /// Not running and holding no elapsed time.
    Idle,
    /// Running towards zero.
    Active,
    /// Holding elapsed time, waiting for `resume`, `cancel` or `finish`.
    Paused,
}

/// Payload for `helper.timer@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimerState {
    pub state: TimerPhase,
    pub duration_secs: f64,
    pub remaining_secs: f64,
    pub elapsed_secs: f64,
}

impl TypedSchema for TimerState {
    fn schema_name() -> SchemaName {
        helper_timer()
    }

    fn schema_descriptor() -> Schema {
        helper_timer_schema()
    }
}

/// Action accepted by `helper.timer.request@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimerAction {
    /// Begin a fresh run, optionally overriding the configured duration.
    Start,
    /// Freeze the remaining time.
    Pause,
    /// Continue a paused run.
    Resume,
    /// Abandon the run and return to idle without emitting `timer.finished@1`.
    Cancel,
    /// End the run now and emit `timer.finished@1`.
    Finish,
}

/// Payload for `helper.timer.request@1`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimerRequest {
    pub action: TimerAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<f64>,
}

impl TypedSchema for TimerRequest {
    fn schema_name() -> SchemaName {
        helper_timer_request()
    }

    fn schema_descriptor() -> Schema {
        helper_timer_request_schema()
    }
}

/// Payload for `timer.finished@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimerFinished {
    pub duration_secs: f64,
    pub elapsed_secs: f64,
    pub finished_at: DateTime<Utc>,
}

impl TypedSchema for TimerFinished {
    fn schema_name() -> SchemaName {
        timer_finished()
    }

    fn schema_descriptor() -> Schema {
        timer_finished_schema()
    }
}

/// Shared aggregate counts every virtual group reports.
///
/// No `deny_unknown_fields` here: this struct is `#[serde(flatten)]`-ed into the group state
/// payloads, and serde cannot combine flattening with unknown-field rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupAggregate {
    /// At least one known member reports `on`.
    pub any_on: bool,
    /// Every member is known and reports `on`.
    pub all_on: bool,
    /// Number of members reporting `on`.
    pub on_count: usize,
    /// Total configured members.
    pub member_count: usize,
    /// Members that have not reported any state yet.
    pub unknown_count: usize,
}

/// Payload for `group.light@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LightGroupState {
    /// Aggregate on/off counts across every member.
    #[serde(flatten)]
    pub aggregate: GroupAggregate,
    /// Mean brightness across members that reported a level, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brightness: Option<f64>,
}

impl TypedSchema for LightGroupState {
    fn schema_name() -> SchemaName {
        group_light()
    }

    fn schema_descriptor() -> Schema {
        group_light_schema()
    }
}

/// Payload for `group.switch@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchGroupState {
    /// Aggregate on/off counts across every member.
    #[serde(flatten)]
    pub aggregate: GroupAggregate,
}

impl TypedSchema for SwitchGroupState {
    fn schema_name() -> SchemaName {
        group_switch()
    }

    fn schema_descriptor() -> Schema {
        group_switch_schema()
    }
}

/// Payload for `group.binary_sensor@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinarySensorGroupState {
    /// Aggregate on/off counts across every member.
    #[serde(flatten)]
    pub aggregate: GroupAggregate,
}

impl TypedSchema for BinarySensorGroupState {
    fn schema_name() -> SchemaName {
        group_binary_sensor()
    }

    fn schema_descriptor() -> Schema {
        group_binary_sensor_schema()
    }
}

/// Reset cycle a [`UtilityMeterState`] accumulates over.
///
/// ```
/// use chrono::{TimeZone, Utc};
/// use totem_adapter_helpers::schemas::MeterCycle;
/// use totem_adapter_helpers::utility_meter::cycle_bounds;
///
/// // Wednesday 18 March 2026, 15:00 UTC.
/// let now = Utc.with_ymd_and_hms(2026, 3, 18, 15, 0, 0).unwrap();
/// let start = |cycle| cycle_bounds(cycle, now).0;
/// let midnight = |day| Utc.with_ymd_and_hms(2026, 3, day, 0, 0, 0).unwrap();
/// assert_eq!(start(MeterCycle::Daily), midnight(18));
/// assert_eq!(start(MeterCycle::Weekly), midnight(16), "the Monday of that week");
/// assert_eq!(start(MeterCycle::Monthly), midnight(1));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeterCycle {
    /// Resets at 00:00 UTC every day.
    Daily,
    /// Resets at 00:00 UTC every Monday.
    Weekly,
    /// Resets at 00:00 UTC on the first of every month.
    Monthly,
}

/// Payload for `utility.meter@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UtilityMeterState {
    /// Accumulated total for the current cycle; never negative.
    pub total: f64,
    /// Unit inherited from the source counter.
    pub unit: String,
    /// Cycle this total belongs to.
    pub cycle: MeterCycle,
    /// Inclusive start of the current cycle.
    pub cycle_start: DateTime<Utc>,
    /// Exclusive end of the current cycle.
    pub cycle_end: DateTime<Utc>,
    /// Last accepted source reading, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_source_value: Option<f64>,
    /// Number of detected source counter resets in the current cycle.
    pub resets: u64,
    /// Number of accepted source samples in the current cycle.
    pub samples: u64,
}

impl TypedSchema for UtilityMeterState {
    fn schema_name() -> SchemaName {
        utility_meter()
    }

    fn schema_descriptor() -> Schema {
        utility_meter_schema()
    }
}

/// Action accepted by `utility.meter.request@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeterAction {
    /// Zero the current cycle total, keeping the source baseline.
    Reset,
}

/// Payload for `utility.meter.request@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UtilityMeterRequest {
    pub action: MeterAction,
}

impl TypedSchema for UtilityMeterRequest {
    fn schema_name() -> SchemaName {
        utility_meter_request()
    }

    fn schema_descriptor() -> Schema {
        utility_meter_request_schema()
    }
}

/// Payload for `derived.aggregate@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AggregateState {
    /// Smallest reported value, if any source has reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    /// Largest reported value, if any source has reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    /// Arithmetic mean of reported values, if any source has reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mean: Option<f64>,
    /// Sum of reported values; `0.0` when nothing has reported.
    pub sum: f64,
    /// Number of sources that have reported at least once.
    pub count: usize,
    /// Unit shared by the sources, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Last value per source path, in deterministic path order.
    pub sources: BTreeMap<String, f64>,
}

impl TypedSchema for AggregateState {
    fn schema_name() -> SchemaName {
        derived_aggregate()
    }

    fn schema_descriptor() -> Schema {
        derived_aggregate_schema()
    }
}

/// Payload for `helper.proxy.repoint@1`: swaps a proxy's target (and optional fallback) at runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyRepointRequest {
    /// New primary target device path.
    pub target: String,
    /// Optional replacement backup device path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
}

impl TypedSchema for ProxyRepointRequest {
    fn schema_name() -> SchemaName {
        helper_proxy_repoint()
    }

    fn schema_descriptor() -> Schema {
        helper_proxy_repoint_schema()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_schema_name_parses_and_is_standard() {
        for schema in all_schemas() {
            assert_eq!(
                schema.safety,
                SafetyClass::Standard,
                "{} must be SafetyClass::Standard",
                schema.name
            );
            assert!(!schema.ephemeral, "{} must not be ephemeral", schema.name);
        }
    }

    #[test]
    fn state_schemas_are_retained_and_request_schemas_are_not() {
        for schema in all_schemas() {
            let name = schema.name.as_str();
            let is_request = name.ends_with(".request@1") || name == "helper.proxy.repoint@1";
            // `timer.finished@1` is a one-shot Fact: retaining it would replay a stale
            // "finished" to every future subscriber.
            let is_one_shot = name == "timer.finished@1";
            assert_eq!(
                schema.retained,
                !is_request && !is_one_shot,
                "{name} retained flag is wrong"
            );
        }
    }

    #[test]
    fn request_payloads_reject_unknown_fields() {
        assert!(serde_json::from_value::<InputNumberRequest>(json!({
            "action": "set", "value": 1.0, "extra": true
        }))
        .is_err());
        assert!(serde_json::from_value::<CounterRequest>(json!({
            "action": "increment", "nope": 1
        }))
        .is_err());
        assert!(serde_json::from_value::<TimerRequest>(json!({
            "action": "start", "nope": 1
        }))
        .is_err());
    }

    #[test]
    fn group_state_flattens_aggregate_fields() {
        let state = LightGroupState {
            aggregate: GroupAggregate {
                any_on: true,
                all_on: false,
                on_count: 1,
                member_count: 2,
                unknown_count: 0,
            },
            brightness: Some(0.5),
        };
        let value = serde_json::to_value(&state).unwrap();
        assert_eq!(value["any_on"], json!(true));
        assert_eq!(value["member_count"], json!(2));
        assert_eq!(value["brightness"], json!(0.5));
        let round: LightGroupState = serde_json::from_value(value).unwrap();
        assert_eq!(round, state);
    }

    #[test]
    fn actions_use_snake_case_on_the_bus() {
        assert_eq!(
            serde_json::to_value(NumberAction::Decrement).unwrap(),
            json!("decrement")
        );
        assert_eq!(
            serde_json::to_value(TimerAction::Finish).unwrap(),
            json!("finish")
        );
        assert_eq!(
            serde_json::to_value(MeterCycle::Monthly).unwrap(),
            json!("monthly")
        );
    }
}
