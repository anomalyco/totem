//! Versioned Request/Response schemas and the causal audit Fact schema for the Wrath
//! configuration Adapter.
//!
//! Every schema in this module is registered with `wrath-core` before the Adapter mounts
//! its Thing, so any client (CLI, MCP, dashboard, AI agent) can discover the exact payload
//! shape from the schema registry instead of hard-coding it.
//!
//! Naming rules used throughout:
//!
//! - `config.<subject>.<verb>.request@1` — what a caller sends to the Adapter
//! - `config.<subject>.<verb>.response@1` — the Adapter's answer, correlated to the request
//! - `config.changed@1` — the audit Fact emitted for every applied mutation (including a
//!   mutation that changed nothing) and once at startup for the head revision when it was
//!   published but never announced
//!
//! # Safety classification, and what `Critical` actually buys
//!
//! The five **mutation** request schemas are declared [`SafetyClass::Critical`]; read
//! requests, every response and the audit Fact are [`SafetyClass::Standard`].
//!
//! `Critical` is not a blanket "the core always asks". What `wrath-core` does is compare
//! the Thing's `mounted_at` with the grant's `created_at`: a grant that **predates** the
//! mount and is not pinned to a `ThingId` is downgraded to `Ask` for a `Critical` schema,
//! while a path-glob grant issued **after** the mount auto-allows it, and an unknown mount
//! time counts as newly mounted. On a fresh start the Adapter's own mutation `Receive`
//! grants predate the mount, so pinning a `Receive` grant to the Thing's `ThingId` is a
//! prerequisite for serving a mutation at all, not hardening; with no policy adapter active
//! the downgrade becomes `Deny(PolicyUnavailable)`. `wrath-core` has no persistence for
//! `ThingId` pins, so they are per-process and must be re-issued on every start.
//!
//! # Tainted callers
//!
//! The Adapter's manifest declares `deny_tainted_llm` on **every** `Receive` grant it holds
//! — the eight request schemas and the `config.changed@1` grant alike — so `wrath-core`
//! refuses to deliver any `llm_derived && tainted_by_external` event to the Adapter at all.
//! Reads are included so a tainted LLM caller never reaches the Adapter at all. That
//! constraint only covers
//! tainted **LLM** callers; the Adapter's own refusal covers every `tainted_by_external`
//! mutation caller, including a non-LLM `ExternalUntrusted` principal.
//!
//! # Payload structs
//!
//! Payload structs are plain data: `Serialize` + `Deserialize`, so the same types serve
//! the bus, tests and generated clients. Request payloads deny unknown fields, so a typo
//! fails closed instead of being silently dropped, and the JSON Schemas below say the
//! same with `additionalProperties: false` on every nested object.

use serde::{Deserialize, Serialize};
use serde_json::json;
use wrath_adapter_sdk::schemas::TypedSchema;
use wrath_adapter_sdk::wrath_core::{Origin, SafetyClass, Schema, SchemaName};

use crate::model::{FlowConfig, HomeConfig, Room};

// ---------------------------------------------------------------------------
// Schema names
// ---------------------------------------------------------------------------

/// Schema name of the read request for the home document.
pub const CONFIG_HOME_GET_REQUEST_SCHEMA: &str = "config.home.get.request@1";
/// Schema name of the response to [`CONFIG_HOME_GET_REQUEST_SCHEMA`].
pub const CONFIG_HOME_GET_RESPONSE_SCHEMA: &str = "config.home.get.response@1";
/// Schema name of the mutation request that replaces the home document.
pub const CONFIG_HOME_SET_REQUEST_SCHEMA: &str = "config.home.set.request@1";
/// Schema name of the response to [`CONFIG_HOME_SET_REQUEST_SCHEMA`].
pub const CONFIG_HOME_SET_RESPONSE_SCHEMA: &str = "config.home.set.response@1";
/// Schema name of the mutation request that inserts or replaces one room.
pub const CONFIG_ROOM_UPSERT_REQUEST_SCHEMA: &str = "config.room.upsert.request@1";
/// Schema name of the response to [`CONFIG_ROOM_UPSERT_REQUEST_SCHEMA`].
pub const CONFIG_ROOM_UPSERT_RESPONSE_SCHEMA: &str = "config.room.upsert.response@1";
/// Schema name of the read request listing every room.
pub const CONFIG_ROOM_LIST_REQUEST_SCHEMA: &str = "config.room.list.request@1";
/// Schema name of the response to [`CONFIG_ROOM_LIST_REQUEST_SCHEMA`].
pub const CONFIG_ROOM_LIST_RESPONSE_SCHEMA: &str = "config.room.list.response@1";
/// Schema name of the mutation request that inserts or replaces one Flow.
pub const CONFIG_FLOW_UPSERT_REQUEST_SCHEMA: &str = "config.flow.upsert.request@1";
/// Schema name of the response to [`CONFIG_FLOW_UPSERT_REQUEST_SCHEMA`].
pub const CONFIG_FLOW_UPSERT_RESPONSE_SCHEMA: &str = "config.flow.upsert.response@1";
/// Schema name of the mutation request that deletes one Flow.
pub const CONFIG_FLOW_REMOVE_REQUEST_SCHEMA: &str = "config.flow.remove.request@1";
/// Schema name of the response to [`CONFIG_FLOW_REMOVE_REQUEST_SCHEMA`].
pub const CONFIG_FLOW_REMOVE_RESPONSE_SCHEMA: &str = "config.flow.remove.response@1";
/// Schema name of the read request listing every Flow.
pub const CONFIG_FLOW_LIST_REQUEST_SCHEMA: &str = "config.flow.list.request@1";
/// Schema name of the response to [`CONFIG_FLOW_LIST_REQUEST_SCHEMA`].
pub const CONFIG_FLOW_LIST_RESPONSE_SCHEMA: &str = "config.flow.list.response@1";
/// Schema name of the mutation request that restores an earlier revision.
pub const CONFIG_ROLLBACK_REQUEST_SCHEMA: &str = "config.rollback.request@1";
/// Schema name of the response to [`CONFIG_ROLLBACK_REQUEST_SCHEMA`].
pub const CONFIG_ROLLBACK_RESPONSE_SCHEMA: &str = "config.rollback.response@1";
/// Schema name of the causal audit Fact emitted after every successful mutation.
pub const CONFIG_CHANGED_SCHEMA: &str = "config.changed@1";

/// Parses one of the static schema-name constants of this module.
///
/// The constants are compile-time literals and every one of them is proven to parse by
/// [`tests::every_schema_name_parses`], so this never fails at runtime.
fn static_schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static wrath-adapter-config schema name is valid")
}

/// Returns the parsed [`SchemaName`] for `config.home.get.request@1`.
pub fn home_get_request_schema_name() -> SchemaName {
    static_schema_name(CONFIG_HOME_GET_REQUEST_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.home.get.response@1`.
pub fn home_get_response_schema_name() -> SchemaName {
    static_schema_name(CONFIG_HOME_GET_RESPONSE_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.home.set.request@1`.
pub fn home_set_request_schema_name() -> SchemaName {
    static_schema_name(CONFIG_HOME_SET_REQUEST_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.home.set.response@1`.
pub fn home_set_response_schema_name() -> SchemaName {
    static_schema_name(CONFIG_HOME_SET_RESPONSE_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.room.upsert.request@1`.
pub fn room_upsert_request_schema_name() -> SchemaName {
    static_schema_name(CONFIG_ROOM_UPSERT_REQUEST_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.room.upsert.response@1`.
pub fn room_upsert_response_schema_name() -> SchemaName {
    static_schema_name(CONFIG_ROOM_UPSERT_RESPONSE_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.room.list.request@1`.
pub fn room_list_request_schema_name() -> SchemaName {
    static_schema_name(CONFIG_ROOM_LIST_REQUEST_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.room.list.response@1`.
pub fn room_list_response_schema_name() -> SchemaName {
    static_schema_name(CONFIG_ROOM_LIST_RESPONSE_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.flow.upsert.request@1`.
pub fn flow_upsert_request_schema_name() -> SchemaName {
    static_schema_name(CONFIG_FLOW_UPSERT_REQUEST_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.flow.upsert.response@1`.
pub fn flow_upsert_response_schema_name() -> SchemaName {
    static_schema_name(CONFIG_FLOW_UPSERT_RESPONSE_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.flow.remove.request@1`.
pub fn flow_remove_request_schema_name() -> SchemaName {
    static_schema_name(CONFIG_FLOW_REMOVE_REQUEST_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.flow.remove.response@1`.
pub fn flow_remove_response_schema_name() -> SchemaName {
    static_schema_name(CONFIG_FLOW_REMOVE_RESPONSE_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.flow.list.request@1`.
pub fn flow_list_request_schema_name() -> SchemaName {
    static_schema_name(CONFIG_FLOW_LIST_REQUEST_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.flow.list.response@1`.
pub fn flow_list_response_schema_name() -> SchemaName {
    static_schema_name(CONFIG_FLOW_LIST_RESPONSE_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.rollback.request@1`.
pub fn rollback_request_schema_name() -> SchemaName {
    static_schema_name(CONFIG_ROLLBACK_REQUEST_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.rollback.response@1`.
pub fn rollback_response_schema_name() -> SchemaName {
    static_schema_name(CONFIG_ROLLBACK_RESPONSE_SCHEMA)
}

/// Returns the parsed [`SchemaName`] for `config.changed@1`.
pub fn config_changed_schema_name() -> SchemaName {
    static_schema_name(CONFIG_CHANGED_SCHEMA)
}

// ---------------------------------------------------------------------------
// Name lists
// ---------------------------------------------------------------------------

/// Every request schema the configuration Adapter accepts, in a stable order.
pub fn request_schema_names() -> Vec<SchemaName> {
    vec![
        home_get_request_schema_name(),
        home_set_request_schema_name(),
        room_upsert_request_schema_name(),
        room_list_request_schema_name(),
        flow_upsert_request_schema_name(),
        flow_remove_request_schema_name(),
        flow_list_request_schema_name(),
        rollback_request_schema_name(),
    ]
}

/// Every response schema the configuration Adapter emits, in a stable order.
pub fn response_schema_names() -> Vec<SchemaName> {
    vec![
        home_get_response_schema_name(),
        home_set_response_schema_name(),
        room_upsert_response_schema_name(),
        room_list_response_schema_name(),
        flow_upsert_response_schema_name(),
        flow_remove_response_schema_name(),
        flow_list_response_schema_name(),
        rollback_response_schema_name(),
    ]
}

/// The mutation request schemas: the ones declared [`SafetyClass::Critical`].
///
/// `Critical` downgrades a grant that **predates** the Thing's mount and is not pinned to
/// the configuration Thing's `ThingId` to `Ask` (or to `Deny(PolicyUnavailable)` when no
/// policy adapter is active); a path-glob grant issued after the mount auto-allows. The
/// Adapter's manifest declares `deny_tainted_llm` on its `Receive` grants for these five
/// schemas, and on its read and `config.changed@1` `Receive` grants too.
pub fn mutation_request_schema_names() -> Vec<SchemaName> {
    vec![
        home_set_request_schema_name(),
        room_upsert_request_schema_name(),
        flow_upsert_request_schema_name(),
        flow_remove_request_schema_name(),
        rollback_request_schema_name(),
    ]
}

/// The read-only request schemas, all [`SafetyClass::Standard`].
pub fn read_request_schema_names() -> Vec<SchemaName> {
    vec![
        home_get_request_schema_name(),
        room_list_request_schema_name(),
        flow_list_request_schema_name(),
    ]
}

// ---------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------

/// Builds one non-retained, non-ephemeral descriptor.
fn descriptor(
    name: SchemaName,
    json_schema: serde_json::Value,
    safety: SafetyClass,
    description: &str,
) -> Schema {
    Schema::new(name, json_schema)
        .with_retained(false)
        .with_ephemeral(false)
        .with_safety(safety)
        .with_description(description)
}

/// JSON Schema of an empty read request: no fields, unknown fields rejected.
fn empty_request_json() -> serde_json::Value {
    json!({
        "type": "object",
        "properties": {},
        "additionalProperties": false
    })
}

/// JSON Schema of the shared `dry_run` / `reason` mutation request fields.
fn mutation_request_json(
    required: serde_json::Value,
    properties: serde_json::Value,
) -> serde_json::Value {
    let mut props = properties
        .as_object()
        .cloned()
        .unwrap_or_else(serde_json::Map::new);
    props.insert(
        "dry_run".to_string(),
        json!({
            "type": "boolean",
            "default": false,
            "description": "Validate the change without writing anything and without emitting config.changed@1"
        }),
    );
    props.insert(
        "reason".to_string(),
        json!({
            "type": "string",
            "maxLength": 512,
            "description": "Why the change is being made; recorded in the revision metadata and the audit Fact; at most 512 characters"
        }),
    );
    json!({
        "type": "object",
        "required": required,
        "properties": props,
        "additionalProperties": false
    })
}

/// JSON Schema of the `home.toml` document.
///
/// Every object denies unknown properties, matching the model's `deny_unknown_fields`.
fn home_json() -> serde_json::Value {
    json!({
        "type": "object",
        "required": ["name"],
        "additionalProperties": false,
        "properties": {
            "name": { "type": "string", "minLength": 1, "maxLength": 128 },
            "time_zone": { "type": "string", "minLength": 1, "maxLength": 64 },
            "temperature_unit": { "type": "string", "enum": ["celsius", "fahrenheit"] },
            "homes": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["id", "name"],
                    "additionalProperties": false,
                    "properties": {
                        "id": { "type": "string", "minLength": 1, "maxLength": 64 },
                        "name": { "type": "string", "minLength": 1, "maxLength": 128 },
                        "time_zone": { "type": "string", "minLength": 1, "maxLength": 64 },
                        "primary": { "type": "boolean" }
                    }
                }
            }
        }
    })
}

/// JSON Schema of one room inside `rooms.toml`.
///
/// The object denies unknown properties, matching the model's `deny_unknown_fields`.
fn room_json() -> serde_json::Value {
    json!({
        "type": "object",
        "required": ["id", "name"],
        "additionalProperties": false,
        "properties": {
            "id": { "type": "string", "minLength": 1, "maxLength": 64 },
            "name": { "type": "string", "minLength": 1, "maxLength": 128 },
            "thing_paths": { "type": "array", "items": { "type": "string" } },
            "friendly_names": {
                "type": "object",
                "additionalProperties": { "type": "string" }
            }
        }
    })
}

/// JSON Schema of one Flow (`flows/<id>.toml`).
///
/// Every object denies unknown properties, matching the model's `deny_unknown_fields`.
fn flow_json() -> serde_json::Value {
    json!({
        "type": "object",
        "required": ["id", "trigger", "emit"],
        "additionalProperties": false,
        "properties": {
            "id": { "type": "string", "minLength": 1, "maxLength": 64 },
            "enabled": { "type": "boolean", "default": true },
            "description": { "type": "string", "maxLength": 512 },
            "trigger": {
                "type": "object",
                "required": ["path_glob", "schema"],
                "additionalProperties": false,
                "properties": {
                    "path_glob": { "type": "string" },
                    "schema": { "type": "string", "description": "Schema name in family@major form" }
                }
            },
            "filters": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["op", "pointer"],
                    "additionalProperties": false,
                    "properties": {
                        "op": {
                            "type": "string",
                            "enum": [
                                "field_equals",
                                "field_not_equals",
                                "field_exists",
                                "greater_than",
                                "greater_or_equal",
                                "less_than",
                                "less_or_equal",
                                "contains"
                            ]
                        },
                        "pointer": { "type": "string", "minLength": 1, "maxLength": 256 },
                        "value": { "description": "TOML-representable JSON value; required for every op except field_exists" }
                    }
                }
            },
            "emit": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "required": ["target_path", "schema"],
                    "additionalProperties": false,
                    "properties": {
                        "target_path": { "type": "string" },
                        "schema": { "type": "string", "description": "Schema name in family@major form" },
                        "deadline_ms": { "type": "integer", "minimum": 1, "maximum": 600000 },
                        "payload": { "type": "object" }
                    }
                }
            }
        }
    })
}

/// JSON Schema of the shared `ok` / `error` response fields plus extra properties.
fn response_json(required: serde_json::Value, properties: serde_json::Value) -> serde_json::Value {
    let mut props = properties
        .as_object()
        .cloned()
        .unwrap_or_else(serde_json::Map::new);
    props.insert("ok".to_string(), json!({ "type": "boolean" }));
    props.insert(
        "error".to_string(),
        json!({
            "type": "string",
            "description": "Redaction-safe failure reason; present only when ok is false"
        }),
    );
    json!({
        "type": "object",
        "required": required,
        "properties": props
    })
}

/// Every schema descriptor the configuration Adapter registers: the eight request
/// schemas, the eight response schemas and the `config.changed@1` audit Fact.
///
/// Registration order is stable so manifests and tests can rely on it.
pub fn config_management_schemas() -> Vec<Schema> {
    vec![
        descriptor(
            home_get_request_schema_name(),
            empty_request_json(),
            SafetyClass::Standard,
            "Read the home configuration document (home.toml)",
        ),
        descriptor(
            home_get_response_schema_name(),
            response_json(
                json!(["ok", "revision"]),
                json!({
                    "home": home_json(),
                    "revision": { "type": "integer", "minimum": 0 }
                }),
            ),
            SafetyClass::Standard,
            "Answer to config.home.get.request@1: the home document and the revision it came from",
        ),
        descriptor(
            home_set_request_schema_name(),
            mutation_request_json(json!(["home"]), json!({ "home": home_json() })),
            SafetyClass::Critical,
            "Replace the home configuration document (home.toml); Critical, so a grant that predates the mount and is not pinned to the ThingId downgrades to Ask",
        ),
        descriptor(
            home_set_response_schema_name(),
            response_json(
                json!(["ok", "dry_run", "changed_paths"]),
                json!({
                    "dry_run": { "type": "boolean" },
                    "revision": { "type": "integer", "minimum": 0, "description": "Revision after the change, unchanged when the change was a no-op; absent for a dry run or a failure" },
                    "changed_paths": { "type": "array", "items": { "type": "string" } },
                    "kept": { "type": "array", "items": { "type": "string" }, "description": "Copies kept of files changed by hand before the hub wrote over them" }
                }),
            ),
            SafetyClass::Standard,
            "Answer to config.home.set.request@1",
        ),
        descriptor(
            room_upsert_request_schema_name(),
            mutation_request_json(json!(["room"]), json!({ "room": room_json() })),
            SafetyClass::Critical,
            "Insert or replace one room in rooms.toml; Critical, so a grant that predates the mount and is not pinned to the ThingId downgrades to Ask",
        ),
        descriptor(
            room_upsert_response_schema_name(),
            response_json(
                json!(["ok", "dry_run", "changed_paths", "room_id"]),
                json!({
                    "dry_run": { "type": "boolean" },
                    "revision": { "type": "integer", "minimum": 0, "description": "Revision after the change, unchanged when the change was a no-op" },
                    "changed_paths": { "type": "array", "items": { "type": "string" } },
                    "kept": { "type": "array", "items": { "type": "string" }, "description": "Copies kept of files changed by hand before the hub wrote over them" },
                    "room_id": { "type": "string" }
                }),
            ),
            SafetyClass::Standard,
            "Answer to config.room.upsert.request@1",
        ),
        descriptor(
            room_list_request_schema_name(),
            empty_request_json(),
            SafetyClass::Standard,
            "List every room (rooms.toml)",
        ),
        descriptor(
            room_list_response_schema_name(),
            response_json(
                json!(["ok", "rooms", "revision"]),
                json!({
                    "rooms": { "type": "array", "items": room_json() },
                    "revision": { "type": "integer", "minimum": 0 }
                }),
            ),
            SafetyClass::Standard,
            "Answer to config.room.list.request@1: every room and the revision it came from",
        ),
        descriptor(
            flow_upsert_request_schema_name(),
            mutation_request_json(json!(["flow"]), json!({ "flow": flow_json() })),
            SafetyClass::Critical,
            "Insert or replace one Flow in flows/<id>.toml; Critical, so a grant that predates the mount and is not pinned to the ThingId downgrades to Ask",
        ),
        descriptor(
            flow_upsert_response_schema_name(),
            response_json(
                json!(["ok", "dry_run", "changed_paths", "flow_id"]),
                json!({
                    "dry_run": { "type": "boolean" },
                    "revision": { "type": "integer", "minimum": 0, "description": "Revision after the change, unchanged when the change was a no-op" },
                    "changed_paths": { "type": "array", "items": { "type": "string" } },
                    "kept": { "type": "array", "items": { "type": "string" }, "description": "Copies kept of files changed by hand before the hub wrote over them" },
                    "flow_id": { "type": "string" }
                }),
            ),
            SafetyClass::Standard,
            "Answer to config.flow.upsert.request@1",
        ),
        descriptor(
            flow_remove_request_schema_name(),
            mutation_request_json(
                json!(["id"]),
                json!({ "id": { "type": "string", "minLength": 1, "maxLength": 64 } }),
            ),
            SafetyClass::Critical,
            "Delete one Flow (flows/<id>.toml); Critical, so a grant that predates the mount and is not pinned to the ThingId downgrades to Ask",
        ),
        descriptor(
            flow_remove_response_schema_name(),
            response_json(
                json!(["ok", "dry_run", "changed_paths", "id", "removed"]),
                json!({
                    "dry_run": { "type": "boolean" },
                    "revision": { "type": "integer", "minimum": 0, "description": "Revision after the change, unchanged when the change was a no-op" },
                    "changed_paths": { "type": "array", "items": { "type": "string" } },
                    "kept": { "type": "array", "items": { "type": "string" }, "description": "Copies kept of files changed by hand before the hub wrote over them" },
                    "id": { "type": "string" },
                    "removed": { "type": "boolean", "description": "True only when a Flow file was actually deleted" }
                }),
            ),
            SafetyClass::Standard,
            "Answer to config.flow.remove.request@1",
        ),
        descriptor(
            flow_list_request_schema_name(),
            empty_request_json(),
            SafetyClass::Standard,
            "List every Flow (flows/*.toml)",
        ),
        descriptor(
            flow_list_response_schema_name(),
            response_json(
                json!(["ok", "flows", "revision"]),
                json!({
                    "flows": { "type": "array", "items": flow_json() },
                    "revision": { "type": "integer", "minimum": 0 },
                    "not_loaded": { "type": "array", "items": { "type": "string" }, "description": "Routine files the hub cannot use and left out, each with the problem" }
                }),
            ),
            SafetyClass::Standard,
            "Answer to config.flow.list.request@1: every Flow and the revision it came from",
        ),
        descriptor(
            rollback_request_schema_name(),
            mutation_request_json(
                json!(["revision"]),
                json!({ "revision": { "type": "integer", "minimum": 0, "description": "Revision to restore exactly" } }),
            ),
            SafetyClass::Critical,
            "Restore the configuration tree to an earlier revision; Critical, so a grant that predates the mount and is not pinned to the ThingId downgrades to Ask",
        ),
        descriptor(
            rollback_response_schema_name(),
            response_json(
                json!(["ok", "dry_run", "changed_paths"]),
                json!({
                    "dry_run": { "type": "boolean" },
                    "revision": { "type": "integer", "minimum": 0, "description": "Revision after the change, unchanged when the change was a no-op" },
                    "rolled_back_to": { "type": "integer", "minimum": 0 },
                    "changed_paths": { "type": "array", "items": { "type": "string" } },
                    "kept": { "type": "array", "items": { "type": "string" }, "description": "Copies kept of files changed by hand before the hub wrote over them" }
                }),
            ),
            SafetyClass::Standard,
            "Answer to config.rollback.request@1",
        ),
        descriptor(
            config_changed_schema_name(),
            json!({
                "type": "object",
                "required": [
                    "revision",
                    "previous_revision",
                    "change",
                    "changed_paths",
                    "actor_principal",
                    "actor_origin",
                    "at"
                ],
                "additionalProperties": false,
                "properties": {
                    "revision": { "type": "integer", "minimum": 0 },
                    "previous_revision": { "type": "integer", "minimum": 0 },
                    "change": {
                        "type": "string",
                        "enum": [
                            "home.set",
                            "room.upsert",
                            "flow.upsert",
                            "flow.remove",
                            "rollback",
                            "reconcile"
                        ]
                    },
                    "target": { "type": "string", "description": "Room id or Flow id; absent for home.set, rollback and reconcile" },
                    "changed_paths": { "type": "array", "items": { "type": "string" } },
                    "actor_principal": { "type": "string", "description": "Principal that requested the change (human or AI agent)" },
                    "actor_origin": {
                        "type": "string",
                        "enum": ["human", "adapter", "external_untrusted", "llm_derived"]
                    },
                    "reason": { "type": "string", "maxLength": 512 },
                    "request_id": { "type": "string", "description": "EventId of the causing Request; absent for a reconcile Fact" },
                    "correlation_id": { "type": "string" },
                    "rolled_back_to": { "type": "integer", "minimum": 0 },
                    "at": { "type": "string", "format": "date-time" }
                }
            }),
            SafetyClass::Standard,
            "Audit Fact emitted for every applied configuration mutation (including one that changed nothing) and once at startup for a revision that was published but never announced",
        ),
    ]
}

// ---------------------------------------------------------------------------
// Change kinds
// ---------------------------------------------------------------------------

/// `ConfigChanged::change` value for a replaced home document.
pub const CHANGE_HOME_SET: &str = "home.set";
/// `ConfigChanged::change` value for an inserted or replaced room.
pub const CHANGE_ROOM_UPSERT: &str = "room.upsert";
/// `ConfigChanged::change` value for an inserted or replaced Flow.
pub const CHANGE_FLOW_UPSERT: &str = "flow.upsert";
/// `ConfigChanged::change` value for a deleted Flow.
pub const CHANGE_FLOW_REMOVE: &str = "flow.remove";
/// `ConfigChanged::change` value for a rollback to an earlier revision.
pub const CHANGE_ROLLBACK: &str = "rollback";
/// `ConfigChanged::change` value for a startup reconciliation Fact: a revision was
/// published on disk but its audit Fact was never announced, so the Adapter announces the
/// head revision as a root Fact when it starts.
pub const CHANGE_RECONCILE: &str = "reconcile";

/// Renders an [`Origin`] as the stable label recorded in revision metadata and in the
/// `config.changed@1` audit Fact.
pub fn origin_label(origin: Origin) -> &'static str {
    match origin {
        Origin::PhysicalControl => "physical_control",
        Origin::Human => "human",
        Origin::Adapter => "adapter",
        Origin::ExternalUntrusted => "external_untrusted",
        Origin::LlmDerived => "llm_derived",
    }
}

// ---------------------------------------------------------------------------
// Typed schemas (wrath-adapter-sdk)
// ---------------------------------------------------------------------------

/// Returns the registered descriptor for `name` out of [`config_management_schemas`].
///
/// Every configuration schema has exactly one descriptor in that list; the lookup
/// cannot fail for the seventeen static names, and the `expect` documents that
/// invariant instead of hiding a mismatch behind a default descriptor.
fn descriptor_for(name: &SchemaName) -> Schema {
    config_management_schemas()
        .into_iter()
        .find(|schema| schema.name == *name)
        .expect("every configuration schema has a registered descriptor")
}

/// Implements [`TypedSchema`] for one payload type from its existing name function.
macro_rules! impl_typed_schema {
    ($ty:ident => $name:path) => {
        impl TypedSchema for $ty {
            fn schema_name() -> SchemaName {
                $name()
            }

            fn schema_descriptor() -> Schema {
                descriptor_for(&$name())
            }
        }
    };
}

impl_typed_schema!(HomeGetRequest => home_get_request_schema_name);
impl_typed_schema!(HomeGetResponse => home_get_response_schema_name);
impl_typed_schema!(HomeSetRequest => home_set_request_schema_name);
impl_typed_schema!(HomeSetResponse => home_set_response_schema_name);
impl_typed_schema!(RoomUpsertRequest => room_upsert_request_schema_name);
impl_typed_schema!(RoomUpsertResponse => room_upsert_response_schema_name);
impl_typed_schema!(RoomListRequest => room_list_request_schema_name);
impl_typed_schema!(RoomListResponse => room_list_response_schema_name);
impl_typed_schema!(FlowUpsertRequest => flow_upsert_request_schema_name);
impl_typed_schema!(FlowUpsertResponse => flow_upsert_response_schema_name);
impl_typed_schema!(FlowRemoveRequest => flow_remove_request_schema_name);
impl_typed_schema!(FlowRemoveResponse => flow_remove_response_schema_name);
impl_typed_schema!(FlowListRequest => flow_list_request_schema_name);
impl_typed_schema!(FlowListResponse => flow_list_response_schema_name);
impl_typed_schema!(RollbackRequest => rollback_request_schema_name);
impl_typed_schema!(RollbackResponse => rollback_response_schema_name);
impl_typed_schema!(ConfigChanged => config_changed_schema_name);

// ---------------------------------------------------------------------------
// Payloads
// ---------------------------------------------------------------------------

/// Payload of `config.home.get.request@1`. Takes no fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeGetRequest {}

/// Payload of `config.home.get.response@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HomeGetResponse {
    /// Whether the read succeeded.
    pub ok: bool,
    /// The home document, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<HomeConfig>,
    /// Highest published revision at read time.
    pub revision: u64,
    /// Redaction-safe failure reason; `None` when `ok` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Payload of `config.home.set.request@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeSetRequest {
    /// The complete replacement home document.
    pub home: HomeConfig,
    /// Validate without writing anything and without emitting `config.changed@1`.
    #[serde(default)]
    pub dry_run: bool,
    /// Why the change is being made; recorded in the revision and the audit Fact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload of `config.home.set.response@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HomeSetResponse {
    /// Whether the change was applied (or, for a dry run, would be valid).
    pub ok: bool,
    /// Whether this answer describes a dry run.
    pub dry_run: bool,
    /// The new revision; `None` for a dry run and for a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    /// Root-relative paths the change touched; empty for a dry run.
    pub changed_paths: Vec<String>,
    /// Copies the hub kept of files a person had changed by hand before it wrote over them,
    /// root-relative (`home.toml.kept-<date>`); empty when nothing was kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<String>,
    /// Redaction-safe failure reason; `None` when `ok` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Payload of `config.room.upsert.request@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomUpsertRequest {
    /// The room to insert or replace, keyed by its id.
    pub room: Room,
    /// Validate without writing anything and without emitting `config.changed@1`.
    #[serde(default)]
    pub dry_run: bool,
    /// Why the change is being made; recorded in the revision and the audit Fact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload of `config.room.upsert.response@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoomUpsertResponse {
    /// Whether the change was applied (or, for a dry run, would be valid).
    pub ok: bool,
    /// Whether this answer describes a dry run.
    pub dry_run: bool,
    /// The new revision; `None` for a dry run and for a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    /// Root-relative paths the change touched; empty for a dry run.
    pub changed_paths: Vec<String>,
    /// Copies the hub kept of files a person had changed by hand before it wrote over them,
    /// root-relative (`home.toml.kept-<date>`); empty when nothing was kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<String>,
    /// Id of the room the request named; empty when the payload could not be parsed.
    pub room_id: String,
    /// Redaction-safe failure reason; `None` when `ok` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Payload of `config.room.list.request@1`. Takes no fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomListRequest {}

/// Payload of `config.room.list.response@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoomListResponse {
    /// Whether the read succeeded.
    pub ok: bool,
    /// Every room, in the order they were created.
    pub rooms: Vec<Room>,
    /// Highest published revision at read time.
    pub revision: u64,
    /// Redaction-safe failure reason; `None` when `ok` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Payload of `config.flow.upsert.request@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowUpsertRequest {
    /// The Flow to insert or replace, keyed by its id.
    pub flow: FlowConfig,
    /// Validate without writing anything and without emitting `config.changed@1`.
    #[serde(default)]
    pub dry_run: bool,
    /// Why the change is being made; recorded in the revision and the audit Fact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload of `config.flow.upsert.response@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowUpsertResponse {
    /// Whether the change was applied (or, for a dry run, would be valid).
    pub ok: bool,
    /// Whether this answer describes a dry run.
    pub dry_run: bool,
    /// The new revision; `None` for a dry run and for a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    /// Root-relative paths the change touched; empty for a dry run.
    pub changed_paths: Vec<String>,
    /// Copies the hub kept of files a person had changed by hand before it wrote over them,
    /// root-relative (`home.toml.kept-<date>`); empty when nothing was kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<String>,
    /// Id of the Flow the request named; empty when the payload could not be parsed.
    pub flow_id: String,
    /// Redaction-safe failure reason; `None` when `ok` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Payload of `config.flow.remove.request@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowRemoveRequest {
    /// Id of the Flow to delete.
    pub id: String,
    /// Validate without writing anything and without emitting `config.changed@1`.
    #[serde(default)]
    pub dry_run: bool,
    /// Why the change is being made; recorded in the revision and the audit Fact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload of `config.flow.remove.response@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowRemoveResponse {
    /// Whether the change was applied (or, for a dry run, would be valid).
    pub ok: bool,
    /// Whether this answer describes a dry run.
    pub dry_run: bool,
    /// The new revision; `None` for a dry run and for a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    /// Root-relative paths the change touched; empty for a dry run.
    pub changed_paths: Vec<String>,
    /// Copies the hub kept of files a person had changed by hand before it wrote over them,
    /// root-relative (`home.toml.kept-<date>`); empty when nothing was kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<String>,
    /// Id of the Flow the request named; empty when the payload could not be parsed.
    pub id: String,
    /// `true` only when a Flow file was actually deleted.
    pub removed: bool,
    /// Redaction-safe failure reason; `None` when `ok` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Payload of `config.flow.list.request@1`. Takes no fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowListRequest {}

/// Payload of `config.flow.list.response@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowListResponse {
    /// Whether the read succeeded.
    pub ok: bool,
    /// Every Flow, sorted by id.
    pub flows: Vec<FlowConfig>,
    /// Highest published revision at read time.
    pub revision: u64,
    /// Redaction-safe failure reason; `None` when `ok` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// One sentence for each routine file the hub cannot use and left out of `flows`: the
    /// file, the line where it has one, and the problem. Empty when every file is used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_loaded: Vec<String>,
}

/// Payload of `config.rollback.request@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackRequest {
    /// Revision to restore exactly.
    pub revision: u64,
    /// Prove the revision exists without writing anything and without emitting
    /// `config.changed@1`.
    #[serde(default)]
    pub dry_run: bool,
    /// Why the rollback is being made; recorded in the revision and the audit Fact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload of `config.rollback.response@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RollbackResponse {
    /// Whether the rollback was applied (or, for a dry run, the revision exists).
    pub ok: bool,
    /// Whether this answer describes a dry run.
    pub dry_run: bool,
    /// The new revision published by the rollback; `None` for a dry run and a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    /// The revision that was restored; `None` for a dry run and for a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_to: Option<u64>,
    /// Root-relative paths the rollback touched; empty for a dry run.
    pub changed_paths: Vec<String>,
    /// Copies the hub kept of files a person had changed by hand before it wrote over them,
    /// root-relative (`home.toml.kept-<date>`); empty when nothing was kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<String>,
    /// Redaction-safe failure reason; `None` when `ok` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Payload of the causal `config.changed@1` audit Fact.
///
/// Every mutation emits a causal Fact derived from the causing Request — including one
/// whose target tree was identical to the live tree, so the Timeline records that a request
/// produced no change — so the Timeline shows which human or AI agent changed
/// configuration, from where, and why. If that derived emit fails the Adapter retries once
/// as a root Fact, and if that fails too the revision stays unannounced and the head is
/// re-announced at the next startup.
///
/// That startup re-announcement is a single **root** Fact with [`CHANGE_RECONCILE`], emitted
/// only for the store's head revision when it was published but never announced (a crash
/// between the write and the audit emit); an intermediate revision whose Fact was lost is
/// not re-announced. Such a Fact has `request_id: None` and `correlation_id: None`, and
/// copies `actor_principal`, `actor_origin` and `reason` from the revision's metadata so
/// the Timeline still names the principal that actually made the change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigChanged {
    /// The revision this mutation published, or the unchanged head for a no-op.
    pub revision: u64,
    /// The revision that was live before this mutation.
    pub previous_revision: u64,
    /// One of [`CHANGE_HOME_SET`], [`CHANGE_ROOM_UPSERT`], [`CHANGE_FLOW_UPSERT`],
    /// [`CHANGE_FLOW_REMOVE`], [`CHANGE_ROLLBACK`] or [`CHANGE_RECONCILE`].
    pub change: String,
    /// Room id or Flow id; `None` for `home.set`, `rollback` and `reconcile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Root-relative posix paths the mutation touched, sorted and de-duplicated; empty when
    /// the mutation changed nothing.
    pub changed_paths: Vec<String>,
    /// The requesting principal (human or AI agent).
    pub actor_principal: String,
    /// [`origin_label`] of the request's provenance origin.
    pub actor_origin: String,
    /// Why the change was made, if the caller said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `EventId` of the causing Request; `None` for a [`CHANGE_RECONCILE`] Fact, which no
    /// Request caused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Correlation id pairing the causing Request with its Response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    /// Set when this mutation was a rollback, naming the revision restored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_to: Option<u64>,
    /// When the Fact was emitted, RFC 3339 UTC.
    pub at: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FlowEmit, FlowFilter, FlowTrigger, HomeEntry, TemperatureUnit};
    use std::collections::{BTreeMap, BTreeSet};

    fn all_name_fns() -> Vec<(&'static str, SchemaName)> {
        vec![
            (
                CONFIG_HOME_GET_REQUEST_SCHEMA,
                home_get_request_schema_name(),
            ),
            (
                CONFIG_HOME_GET_RESPONSE_SCHEMA,
                home_get_response_schema_name(),
            ),
            (
                CONFIG_HOME_SET_REQUEST_SCHEMA,
                home_set_request_schema_name(),
            ),
            (
                CONFIG_HOME_SET_RESPONSE_SCHEMA,
                home_set_response_schema_name(),
            ),
            (
                CONFIG_ROOM_UPSERT_REQUEST_SCHEMA,
                room_upsert_request_schema_name(),
            ),
            (
                CONFIG_ROOM_UPSERT_RESPONSE_SCHEMA,
                room_upsert_response_schema_name(),
            ),
            (
                CONFIG_ROOM_LIST_REQUEST_SCHEMA,
                room_list_request_schema_name(),
            ),
            (
                CONFIG_ROOM_LIST_RESPONSE_SCHEMA,
                room_list_response_schema_name(),
            ),
            (
                CONFIG_FLOW_UPSERT_REQUEST_SCHEMA,
                flow_upsert_request_schema_name(),
            ),
            (
                CONFIG_FLOW_UPSERT_RESPONSE_SCHEMA,
                flow_upsert_response_schema_name(),
            ),
            (
                CONFIG_FLOW_REMOVE_REQUEST_SCHEMA,
                flow_remove_request_schema_name(),
            ),
            (
                CONFIG_FLOW_REMOVE_RESPONSE_SCHEMA,
                flow_remove_response_schema_name(),
            ),
            (
                CONFIG_FLOW_LIST_REQUEST_SCHEMA,
                flow_list_request_schema_name(),
            ),
            (
                CONFIG_FLOW_LIST_RESPONSE_SCHEMA,
                flow_list_response_schema_name(),
            ),
            (
                CONFIG_ROLLBACK_REQUEST_SCHEMA,
                rollback_request_schema_name(),
            ),
            (
                CONFIG_ROLLBACK_RESPONSE_SCHEMA,
                rollback_response_schema_name(),
            ),
            (CONFIG_CHANGED_SCHEMA, config_changed_schema_name()),
        ]
    }

    fn sample_home() -> HomeConfig {
        HomeConfig {
            name: "Example Home".to_string(),
            time_zone: Some("Europe/London".to_string()),
            temperature_unit: TemperatureUnit::Fahrenheit,
            homes: vec![HomeEntry {
                id: "main".to_string(),
                name: "Main".to_string(),
                time_zone: None,
                primary: true,
            }],
        }
    }

    fn sample_room() -> Room {
        let mut friendly_names = BTreeMap::new();
        friendly_names.insert("/things/hall-lamp".to_string(), "Hall lamp".to_string());
        Room {
            id: "hall".to_string(),
            name: "Hall".to_string(),
            thing_paths: vec!["/things/hall-lamp".to_string()],
            friendly_names,
        }
    }

    fn sample_flow() -> FlowConfig {
        FlowConfig {
            id: "evening-lights".to_string(),
            enabled: true,
            description: Some("Turn the hall lamp on in the evening".to_string()),
            trigger: FlowTrigger {
                path_glob: "/things/hall-lamp/**".to_string(),
                schema: "reading@1".to_string(),
            },
            filters: vec![FlowFilter {
                op: "field_equals".to_string(),
                pointer: "/state".to_string(),
                value: Some(json!("on")),
            }],
            emit: vec![FlowEmit {
                target_path: "/things/hall-lamp".to_string(),
                schema: "command@1".to_string(),
                deadline_ms: Some(5_000),
                payload: Some(json!({ "state": "on" })),
            }],
        }
    }

    #[test]
    fn typed_schemas_agree_with_the_registry() {
        let registered = config_management_schemas();
        let typed: Vec<(SchemaName, Schema)> = vec![
            (
                HomeGetRequest::schema_name(),
                HomeGetRequest::schema_descriptor(),
            ),
            (
                HomeGetResponse::schema_name(),
                HomeGetResponse::schema_descriptor(),
            ),
            (
                HomeSetRequest::schema_name(),
                HomeSetRequest::schema_descriptor(),
            ),
            (
                HomeSetResponse::schema_name(),
                HomeSetResponse::schema_descriptor(),
            ),
            (
                RoomUpsertRequest::schema_name(),
                RoomUpsertRequest::schema_descriptor(),
            ),
            (
                RoomUpsertResponse::schema_name(),
                RoomUpsertResponse::schema_descriptor(),
            ),
            (
                RoomListRequest::schema_name(),
                RoomListRequest::schema_descriptor(),
            ),
            (
                RoomListResponse::schema_name(),
                RoomListResponse::schema_descriptor(),
            ),
            (
                FlowUpsertRequest::schema_name(),
                FlowUpsertRequest::schema_descriptor(),
            ),
            (
                FlowUpsertResponse::schema_name(),
                FlowUpsertResponse::schema_descriptor(),
            ),
            (
                FlowRemoveRequest::schema_name(),
                FlowRemoveRequest::schema_descriptor(),
            ),
            (
                FlowRemoveResponse::schema_name(),
                FlowRemoveResponse::schema_descriptor(),
            ),
            (
                FlowListRequest::schema_name(),
                FlowListRequest::schema_descriptor(),
            ),
            (
                FlowListResponse::schema_name(),
                FlowListResponse::schema_descriptor(),
            ),
            (
                RollbackRequest::schema_name(),
                RollbackRequest::schema_descriptor(),
            ),
            (
                RollbackResponse::schema_name(),
                RollbackResponse::schema_descriptor(),
            ),
            (
                ConfigChanged::schema_name(),
                ConfigChanged::schema_descriptor(),
            ),
        ];
        assert_eq!(typed.len(), registered.len());
        for (name, descriptor) in typed {
            let expected = registered
                .iter()
                .find(|schema| schema.name == name)
                .expect("every typed schema is registered");
            assert_eq!(&descriptor, expected, "descriptor mismatch for {name}");
        }
    }

    #[test]
    fn every_schema_name_parses() {
        let names = all_name_fns();
        assert_eq!(names.len(), 17);
        for (raw, parsed) in &names {
            assert_eq!(parsed.as_str(), *raw, "parsed name must round-trip");
            assert_eq!(parsed.major(), 1);
            assert!(parsed.family().starts_with("config."));
        }
    }

    #[test]
    fn mutation_requests_are_critical_and_everything_else_is_standard() {
        let mutations: BTreeSet<SchemaName> = mutation_request_schema_names().into_iter().collect();
        assert_eq!(mutations.len(), 5);
        for schema in config_management_schemas() {
            if mutations.contains(&schema.name) {
                assert_eq!(
                    schema.safety,
                    SafetyClass::Critical,
                    "{} must be Critical",
                    schema.name
                );
            } else {
                assert_eq!(
                    schema.safety,
                    SafetyClass::Standard,
                    "{} must be Standard",
                    schema.name
                );
            }
        }
    }

    #[test]
    fn descriptors_are_non_retained_non_ephemeral_and_described() {
        for schema in config_management_schemas() {
            assert!(!schema.retained, "{} must not be retained", schema.name);
            assert!(!schema.ephemeral, "{} must not be ephemeral", schema.name);
            assert!(
                !schema.description.trim().is_empty(),
                "{} needs a description",
                schema.name
            );
            assert_eq!(
                schema.json_schema.get("type").and_then(|t| t.as_str()),
                Some("object"),
                "{} must describe a JSON object",
                schema.name
            );
        }
    }

    #[test]
    fn management_schemas_has_seventeen_unique_entries_matching_the_name_lists() {
        let schemas = config_management_schemas();
        assert_eq!(schemas.len(), 17);
        let descriptor_names: BTreeSet<SchemaName> =
            schemas.iter().map(|schema| schema.name.clone()).collect();
        assert_eq!(descriptor_names.len(), 17, "descriptors must be unique");

        let declared: BTreeSet<SchemaName> =
            all_name_fns().into_iter().map(|(_, name)| name).collect();
        assert_eq!(descriptor_names, declared);

        let requests = request_schema_names();
        let responses = response_schema_names();
        assert_eq!(requests.len(), 8);
        assert_eq!(responses.len(), 8);
        for name in requests.iter().chain(responses.iter()) {
            assert!(descriptor_names.contains(name), "{name} has no descriptor");
        }
        assert!(descriptor_names.contains(&config_changed_schema_name()));

        let mut split: BTreeSet<SchemaName> = mutation_request_schema_names().into_iter().collect();
        split.extend(read_request_schema_names());
        let request_set: BTreeSet<SchemaName> = requests.into_iter().collect();
        assert_eq!(
            split, request_set,
            "mutation + read must partition requests"
        );
        assert_eq!(read_request_schema_names().len(), 3);
    }

    #[test]
    fn request_payloads_default_dry_run_and_reason() {
        let home: HomeSetRequest =
            serde_json::from_value(json!({ "home": sample_home() })).expect("parses");
        assert!(!home.dry_run);
        assert_eq!(home.reason, None);

        let room: RoomUpsertRequest =
            serde_json::from_value(json!({ "room": sample_room() })).expect("parses");
        assert!(!room.dry_run);
        assert_eq!(room.reason, None);

        let flow: FlowUpsertRequest =
            serde_json::from_value(json!({ "flow": sample_flow() })).expect("parses");
        assert!(!flow.dry_run);
        assert_eq!(flow.reason, None);

        let remove: FlowRemoveRequest =
            serde_json::from_value(json!({ "id": "evening-lights" })).expect("parses");
        assert!(!remove.dry_run);
        assert_eq!(remove.reason, None);

        let rollback: RollbackRequest =
            serde_json::from_value(json!({ "revision": 3 })).expect("parses");
        assert!(!rollback.dry_run);
        assert_eq!(rollback.reason, None);

        assert!(serde_json::from_value::<HomeGetRequest>(json!({})).is_ok());
        assert!(serde_json::from_value::<RoomListRequest>(json!({})).is_ok());
        assert!(serde_json::from_value::<FlowListRequest>(json!({})).is_ok());
    }

    #[test]
    fn request_payloads_reject_unknown_fields() {
        assert!(serde_json::from_value::<HomeGetRequest>(json!({ "id": "hall" })).is_err());
        assert!(serde_json::from_value::<RoomListRequest>(json!({ "limit": 1 })).is_err());
        assert!(serde_json::from_value::<FlowListRequest>(json!({ "limit": 1 })).is_err());
        assert!(serde_json::from_value::<HomeSetRequest>(
            json!({ "home": sample_home(), "dryrun": true })
        )
        .is_err());
        assert!(serde_json::from_value::<RoomUpsertRequest>(
            json!({ "room": sample_room(), "dry_run": true, "force": true })
        )
        .is_err());
        assert!(serde_json::from_value::<FlowUpsertRequest>(
            json!({ "flow": sample_flow(), "replacing": true })
        )
        .is_err());
        assert!(serde_json::from_value::<FlowRemoveRequest>(
            json!({ "id": "evening-lights", "cascade": true })
        )
        .is_err());
        assert!(
            serde_json::from_value::<RollbackRequest>(json!({ "revision": 1, "hard": true }))
                .is_err()
        );
    }

    #[test]
    fn request_and_response_payloads_round_trip() {
        let set = HomeSetRequest {
            home: sample_home(),
            dry_run: true,
            reason: Some("trying a name change".to_string()),
        };
        let value = serde_json::to_value(&set).expect("serialises");
        let back: HomeSetRequest = serde_json::from_value(value).expect("parses");
        assert_eq!(set, back);

        let set_response = HomeSetResponse {
            kept: Vec::new(),
            ok: true,
            dry_run: false,
            revision: Some(7),
            changed_paths: vec!["home.toml".to_string()],
            error: None,
        };
        let value = serde_json::to_value(&set_response).expect("serialises");
        let back: HomeSetResponse = serde_json::from_value(value).expect("parses");
        assert_eq!(set_response, back);

        let get_response = HomeGetResponse {
            ok: true,
            home: Some(sample_home()),
            revision: 7,
            error: None,
        };
        let value = serde_json::to_value(&get_response).expect("serialises");
        let back: HomeGetResponse = serde_json::from_value(value).expect("parses");
        assert_eq!(get_response, back);

        let room = RoomUpsertRequest {
            room: sample_room(),
            dry_run: false,
            reason: Some("adding a room".to_string()),
        };
        let value = serde_json::to_value(&room).expect("serialises");
        let back: RoomUpsertRequest = serde_json::from_value(value).expect("parses");
        assert_eq!(room, back);

        let room_response = RoomUpsertResponse {
            kept: Vec::new(),
            ok: false,
            dry_run: true,
            revision: None,
            changed_paths: Vec::new(),
            room_id: "hall".to_string(),
            error: Some("invalid configuration: room name must not be empty".to_string()),
        };
        let value = serde_json::to_value(&room_response).expect("serialises");
        let back: RoomUpsertResponse = serde_json::from_value(value).expect("parses");
        assert_eq!(room_response, back);

        let room_list = RoomListResponse {
            ok: true,
            rooms: vec![sample_room()],
            revision: 2,
            error: None,
        };
        let value = serde_json::to_value(&room_list).expect("serialises");
        let back: RoomListResponse = serde_json::from_value(value).expect("parses");
        assert_eq!(room_list, back);

        let flow = FlowUpsertRequest {
            flow: sample_flow(),
            dry_run: false,
            reason: None,
        };
        let value = serde_json::to_value(&flow).expect("serialises");
        let back: FlowUpsertRequest = serde_json::from_value(value).expect("parses");
        assert_eq!(flow, back);

        let flow_response = FlowUpsertResponse {
            kept: Vec::new(),
            ok: true,
            dry_run: false,
            revision: Some(9),
            changed_paths: vec!["flows/evening-lights.toml".to_string()],
            flow_id: "evening-lights".to_string(),
            error: None,
        };
        let value = serde_json::to_value(&flow_response).expect("serialises");
        let back: FlowUpsertResponse = serde_json::from_value(value).expect("parses");
        assert_eq!(flow_response, back);

        let remove = FlowRemoveRequest {
            id: "evening-lights".to_string(),
            dry_run: true,
            reason: Some("tidying up".to_string()),
        };
        let value = serde_json::to_value(&remove).expect("serialises");
        let back: FlowRemoveRequest = serde_json::from_value(value).expect("parses");
        assert_eq!(remove, back);

        let remove_response = FlowRemoveResponse {
            kept: Vec::new(),
            ok: true,
            dry_run: false,
            revision: Some(10),
            changed_paths: vec!["flows/evening-lights.toml".to_string()],
            id: "evening-lights".to_string(),
            removed: true,
            error: None,
        };
        let value = serde_json::to_value(&remove_response).expect("serialises");
        let back: FlowRemoveResponse = serde_json::from_value(value).expect("parses");
        assert_eq!(remove_response, back);

        let flow_list = FlowListResponse {
            not_loaded: Vec::new(),
            ok: true,
            flows: vec![sample_flow()],
            revision: 10,
            error: None,
        };
        let value = serde_json::to_value(&flow_list).expect("serialises");
        let back: FlowListResponse = serde_json::from_value(value).expect("parses");
        assert_eq!(flow_list, back);

        let rollback = RollbackRequest {
            revision: 4,
            dry_run: false,
            reason: Some("undoing a bad change".to_string()),
        };
        let value = serde_json::to_value(&rollback).expect("serialises");
        let back: RollbackRequest = serde_json::from_value(value).expect("parses");
        assert_eq!(rollback, back);

        let rollback_response = RollbackResponse {
            kept: Vec::new(),
            ok: true,
            dry_run: false,
            revision: Some(11),
            rolled_back_to: Some(4),
            changed_paths: vec!["home.toml".to_string(), "rooms.toml".to_string()],
            error: None,
        };
        let value = serde_json::to_value(&rollback_response).expect("serialises");
        let back: RollbackResponse = serde_json::from_value(value).expect("parses");
        assert_eq!(rollback_response, back);
    }

    #[test]
    fn absent_optional_fields_are_omitted_when_serialising() {
        let value = serde_json::to_value(HomeSetResponse {
            kept: Vec::new(),
            ok: false,
            dry_run: false,
            revision: None,
            changed_paths: Vec::new(),
            error: None,
        })
        .expect("serialises");
        let object = value.as_object().expect("object");
        assert!(!object.contains_key("revision"));
        assert!(!object.contains_key("error"));
        assert!(object.contains_key("ok"));
    }

    #[test]
    fn config_changed_round_trips() {
        let changed = ConfigChanged {
            revision: 12,
            previous_revision: 11,
            change: CHANGE_ROLLBACK.to_string(),
            target: None,
            changed_paths: vec!["home.toml".to_string()],
            actor_principal: "/agents/example".to_string(),
            actor_origin: "llm_derived".to_string(),
            reason: Some("undoing a bad change".to_string()),
            request_id: Some("0192f0c0-0000-7000-8000-000000000000".to_string()),
            correlation_id: Some("0192f0c0-0000-7000-8000-000000000001".to_string()),
            rolled_back_to: Some(4),
            at: "2026-01-01T00:00:00+00:00".to_string(),
        };
        let value = serde_json::to_value(&changed).expect("serialises");
        let back: ConfigChanged = serde_json::from_value(value).expect("parses");
        assert_eq!(changed, back);
    }

    #[test]
    fn config_changed_round_trips_without_a_request_id() {
        let changed = ConfigChanged {
            revision: 3,
            previous_revision: 1,
            change: CHANGE_RECONCILE.to_string(),
            target: None,
            changed_paths: vec!["rooms.toml".to_string()],
            actor_principal: "/users/root".to_string(),
            actor_origin: "human".to_string(),
            reason: None,
            request_id: None,
            correlation_id: None,
            rolled_back_to: None,
            at: "2026-01-01T00:00:00+00:00".to_string(),
        };
        let value = serde_json::to_value(&changed).expect("serialises");
        let object = value.as_object().expect("object");
        assert!(
            !object.contains_key("request_id"),
            "an absent request id is omitted, not serialised as null"
        );
        let back: ConfigChanged = serde_json::from_value(value).expect("parses");
        assert_eq!(changed, back);
        assert_eq!(back.request_id, None);

        // A payload that omits the field entirely parses too.
        let minimal: ConfigChanged = serde_json::from_value(json!({
            "revision": 3,
            "previous_revision": 1,
            "change": CHANGE_RECONCILE,
            "changed_paths": [],
            "actor_principal": "/users/root",
            "actor_origin": "human",
            "at": "2026-01-01T00:00:00+00:00"
        }))
        .expect("parses");
        assert_eq!(minimal.request_id, None);
        assert_eq!(minimal.change, CHANGE_RECONCILE);
    }

    #[test]
    fn nested_object_schemas_deny_unknown_properties() {
        for (label, schema) in [
            ("home", home_json()),
            ("room", room_json()),
            ("flow", flow_json()),
        ] {
            assert_eq!(
                schema.get("additionalProperties"),
                Some(&json!(false)),
                "{label} must deny unknown properties"
            );
        }
        // The nested objects of the documents deny them too.
        assert_eq!(
            home_json()["properties"]["homes"]["items"]["additionalProperties"],
            json!(false)
        );
        assert_eq!(
            flow_json()["properties"]["trigger"]["additionalProperties"],
            json!(false)
        );
        assert_eq!(
            flow_json()["properties"]["filters"]["items"]["additionalProperties"],
            json!(false)
        );
        assert_eq!(
            flow_json()["properties"]["emit"]["items"]["additionalProperties"],
            json!(false)
        );

        let changed = config_management_schemas()
            .into_iter()
            .find(|schema| schema.name == config_changed_schema_name())
            .expect("the audit Fact descriptor is registered");
        assert_eq!(
            changed.json_schema["additionalProperties"],
            json!(false),
            "config.changed@1 must deny unknown properties"
        );
        let required: Vec<&str> = changed.json_schema["required"]
            .as_array()
            .expect("required is an array")
            .iter()
            .filter_map(|value| value.as_str())
            .collect();
        assert!(
            !required.contains(&"request_id"),
            "request_id is optional now: {required:?}"
        );
        let kinds: Vec<&str> = changed.json_schema["properties"]["change"]["enum"]
            .as_array()
            .expect("the change enum is an array")
            .iter()
            .filter_map(|value| value.as_str())
            .collect();
        assert!(
            kinds.contains(&CHANGE_RECONCILE),
            "the change enum must name the reconcile kind: {kinds:?}"
        );
    }

    #[test]
    fn origin_label_covers_every_origin() {
        assert_eq!(origin_label(Origin::Human), "human");
        assert_eq!(origin_label(Origin::Adapter), "adapter");
        assert_eq!(
            origin_label(Origin::ExternalUntrusted),
            "external_untrusted"
        );
        assert_eq!(origin_label(Origin::LlmDerived), "llm_derived");
    }

    #[test]
    fn change_kinds_are_distinct() {
        let kinds = [
            CHANGE_HOME_SET,
            CHANGE_ROOM_UPSERT,
            CHANGE_FLOW_UPSERT,
            CHANGE_FLOW_REMOVE,
            CHANGE_ROLLBACK,
            CHANGE_RECONCILE,
        ];
        let unique: BTreeSet<&str> = kinds.into_iter().collect();
        assert_eq!(unique.len(), kinds.len());
    }
}
