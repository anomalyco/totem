//! Versioned Totem schemas and typed payload bindings for the scheduler adapter.
//!
//! Four schemas make up the whole surface:
//!
//! | Schema | Direction | Retained | Safety |
//! | --- | --- | --- | --- |
//! | `schedule.state@1` | Fact | yes | Standard |
//! | `schedule.command@1` | Request | no | Critical |
//! | `waste.collection@1` | Fact | yes | Standard |
//! | `waste.reminder@1` | Fact | no | Standard |
//!
//! `schedule.command@1` is Critical because a schedule can be pointed at a thermostat setpoint,
//! an irrigation valve or a lock. Enabling or retargeting one changes what the system will do
//! unattended, so a host must pin an `Allow` grant to the schedule Thing's immutable `ThingId`
//! (with `deny_tainted_llm`) before an agent can drive it without an approval step.

use serde_json::json;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::TypedSchema;

use crate::schedule::{ScheduleCommand, ScheduleView};
use crate::waste::{WasteCollectionState, WasteReminder};

/// Canonical schema name for `schedule.state@1`.
pub const SCHEDULE_STATE_SCHEMA: &str = "schedule.state@1";

/// Canonical schema name for `schedule.command@1`.
pub const SCHEDULE_COMMAND_SCHEMA: &str = "schedule.command@1";

/// Canonical schema name for `waste.collection@1`.
pub const WASTE_COLLECTION_SCHEMA: &str = "waste.collection@1";

/// Canonical schema name for `waste.reminder@1`.
pub const WASTE_REMINDER_SCHEMA: &str = "waste.reminder@1";

/// Returns the parsed `schedule.state@1` name.
pub fn schedule_state() -> SchemaName {
    SchemaName::parse(SCHEDULE_STATE_SCHEMA).expect("static schema name is valid")
}

/// Returns the parsed `schedule.command@1` name.
pub fn schedule_command() -> SchemaName {
    SchemaName::parse(SCHEDULE_COMMAND_SCHEMA).expect("static schema name is valid")
}

/// Returns the parsed `waste.collection@1` name.
pub fn waste_collection() -> SchemaName {
    SchemaName::parse(WASTE_COLLECTION_SCHEMA).expect("static schema name is valid")
}

/// Returns the parsed `waste.reminder@1` name.
pub fn waste_reminder() -> SchemaName {
    SchemaName::parse(WASTE_REMINDER_SCHEMA).expect("static schema name is valid")
}

/// Descriptor for `schedule.state@1` (retained, `SafetyClass::Standard`).
pub fn schedule_state_schema() -> Schema {
    Schema::new(
        schedule_state(),
        json!({
            "type": "object",
            "required": ["schedule", "path", "enabled", "utc_offset", "slot_count", "slot_ids",
                         "current_slot_skipped", "skip_next_any", "skipped_occurrences", "revision"],
            "properties": {
                "schedule": { "type": "string" },
                "path": { "type": "string" },
                "enabled": { "type": "boolean" },
                "utc_offset": { "type": "string" },
                "slot_count": { "type": "integer", "minimum": 0 },
                "slot_ids": { "type": "array", "items": { "type": "string" } },
                "current_slot": { "type": ["string", "null"] },
                "current_slot_name": { "type": ["string", "null"] },
                "current_slot_started_at": { "type": ["string", "null"], "format": "date-time" },
                "current_slot_skipped": { "type": "boolean" },
                "next_slot": { "type": ["string", "null"] },
                "next_slot_name": { "type": ["string", "null"] },
                "next_transition_at": { "type": ["string", "null"], "format": "date-time" },
                "next_transition_kind": { "type": ["string", "null"], "enum": ["start", "end", null] },
                "next_transition_epoch_secs": { "type": ["integer", "null"] },
                "skip_next": { "type": ["string", "null"] },
                "skip_next_any": { "type": "boolean" },
                "skipped_occurrences": { "type": "integer", "minimum": 0 },
                "revision": { "type": "integer", "minimum": 0 },
                "evaluated_at": { "type": ["string", "null"], "format": "date-time" },
                "evaluated_at_epoch_secs": { "type": ["integer", "null"] }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained weekly schedule state: active slot, next transition and skip flags")
}

/// Descriptor for `schedule.command@1` (not retained, `SafetyClass::Critical`).
pub fn schedule_command_schema() -> Schema {
    Schema::new(
        schedule_command(),
        json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["enable", "disable", "skip_next", "clear_skip"]
                },
                "slot": { "type": ["string", "null"] }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Critical)
    .with_description("Enable, disable, skip the next occurrence of, or clear a skip on a schedule")
}

/// Descriptor for `waste.collection@1` (retained, `SafetyClass::Standard`).
pub fn waste_collection_schema() -> Schema {
    Schema::new(
        waste_collection(),
        json!({
            "type": "object",
            "required": ["schedule", "collection", "path", "kind", "label", "next_date",
                         "raw_date", "shifted", "collection_time", "collection_epoch_secs",
                         "days_until", "is_today", "is_tomorrow", "is_this_week",
                         "reminder_due", "reminder_time", "holiday_shift_days", "revision"],
            "properties": {
                "schedule": { "type": "string" },
                "collection": { "type": "string" },
                "path": { "type": "string" },
                "kind": { "type": "string" },
                "label": { "type": "string" },
                "next_date": { "type": "string" },
                "raw_date": { "type": "string" },
                "shifted": { "type": "boolean" },
                "collection_time": { "type": "string" },
                "collection_at": { "type": ["string", "null"], "format": "date-time" },
                "collection_epoch_secs": { "type": "integer" },
                "days_until": { "type": "integer", "minimum": 0 },
                "is_today": { "type": "boolean" },
                "is_tomorrow": { "type": "boolean" },
                "is_this_week": { "type": "boolean" },
                "reminder_due": { "type": "boolean" },
                "reminder_time": { "type": "string" },
                "reminder_at": { "type": ["string", "null"], "format": "date-time" },
                "holiday_shift_days": { "type": "integer", "minimum": 0 },
                "revision": { "type": "integer", "minimum": 0 },
                "evaluated_at": { "type": ["string", "null"], "format": "date-time" },
                "evaluated_at_epoch_secs": { "type": ["integer", "null"] }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained next collection date and countdown for one waste material")
}

/// Descriptor for `waste.reminder@1` (not retained, `SafetyClass::Standard`).
pub fn waste_reminder_schema() -> Schema {
    Schema::new(
        waste_reminder(),
        json!({
            "type": "object",
            "required": ["schedule", "collection", "kind", "label", "collection_date",
                         "collection_at", "reminder_at", "days_until", "triggered_at"],
            "properties": {
                "schedule": { "type": "string" },
                "collection": { "type": "string" },
                "kind": { "type": "string" },
                "label": { "type": "string" },
                "collection_date": { "type": "string" },
                "collection_at": { "type": "string", "format": "date-time" },
                "reminder_at": { "type": "string", "format": "date-time" },
                "days_until": { "type": "integer", "minimum": 0 },
                "triggered_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("One-shot reminder that a waste collection window has opened")
}

/// Returns every schema this adapter registers.
pub fn all_schemas() -> Vec<Schema> {
    vec![
        schedule_state_schema(),
        schedule_command_schema(),
        waste_collection_schema(),
        waste_reminder_schema(),
    ]
}

impl TypedSchema for ScheduleView {
    fn schema_name() -> SchemaName {
        schedule_state()
    }

    fn schema_descriptor() -> Schema {
        schedule_state_schema()
    }
}

impl TypedSchema for ScheduleCommand {
    fn schema_name() -> SchemaName {
        schedule_command()
    }

    fn schema_descriptor() -> Schema {
        schedule_command_schema()
    }
}

impl TypedSchema for WasteCollectionState {
    fn schema_name() -> SchemaName {
        waste_collection()
    }

    fn schema_descriptor() -> Schema {
        waste_collection_schema()
    }
}

impl TypedSchema for WasteReminder {
    fn schema_name() -> SchemaName {
        waste_reminder()
    }

    fn schema_descriptor() -> Schema {
        waste_reminder_schema()
    }
}
