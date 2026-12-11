//! `totem-adapter-health`: one removable smart-home hygiene and diagnostics adapter.
//!
//! The adapter combines four jobs that all answer the same operator question — *what in this
//! home needs attention?* — without writing any other adapter's state:
//!
//! | Job | Output |
//! | --- | --- |
//! | Battery inventory and shopping list | `battery.summary@1`, `battery.alert@1` |
//! | Reset-replaced control | `battery.replaced.request@1` |
//! | Stale/offline watchdog | `health.stale@1` |
//! | Orphan and dangling-reference audit | `health.audit@1` |
//! | Time-in-state tracking | `health.time_in_state@1` |
//!
//! # Architecture
//!
//! [`core::HealthAuditorReducer`] is the pure functional core. Every state machine, threshold
//! decision, shopping-list grouping and report projection is a deterministic function of
//! configuration, previous state and an explicit `now`. The core has no I/O, no clocks, no
//! locks and no async; [`adapter`] is the thin imperative shell that supplies observation
//! times, drives evaluation and emits Facts through the public `totem-adapter-sdk` API.
//! `tests/boundary_rules.rs` enforces the split by auditing imports and forbidden constructs.
//!
//! # What it observes and discloses
//!
//! The adapter holds a `/**` passive receive grant so it can see `battery@1` Facts and activity
//! on watched paths. It republishes only summaries and derived reports, never raw payloads,
//! and never requests another adapter's Thing. A grant on one of its Things therefore discloses
//! path names, battery levels, liveness and room membership for the Things it summarises; treat
//! that grant as sensitive. The adapter declares no network egress and performs no discovery:
//! it is bus-native and has no mDNS, SSDP or vendor-protocol fingerprint.
//!
//! # How it follows Totem's rules for adapters
//!
//! - **Adapter first.** Built only from `totem-adapter-sdk` / `totem-core` public API.
//! - **Removable.** Removing it removes hygiene Facts and nothing else.
//! - **Act through requests.** It writes no other adapter's state; its only inbound
//!   control surface is its own `battery.replaced.request@1`.
//! - **Observable.** Reports and alerts are ordinary versioned Facts.
//! - **Push or pull is hidden.** The same reducer runs whether observations arrive
//!   pushed or are polled by the shell.
//! - **Core stores nothing.** All tracking state lives in this adapter's memory.
//! - **Permissions are grants.** One `/**` receive grant, no egress.
//! - **Clean room.** All code is original. Behaviour was studied from the public
//!   documentation of Battery Notes, Watchman and Spook; no source code was copied.
//! - **Public by default.** No secrets, tokens, host filesystem paths or private
//!   network addresses are carried in any payload.
//!
//! # Safety
//!
//! Every schema is [`totem_adapter_sdk::totem_core::SafetyClass::Standard`]. Recording a battery replacement is a
//! local metadata change and an alert-latch reset; the adapter never actuates hardware. A Flow
//! that orders cells or opens a cover does so downstream with its own grants and safety class.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod adapter;
pub mod config;
pub mod core;
pub mod error;
pub mod schemas;

pub use adapter::{
    alert_thing_path, audit_thing_path, build_health_app, stale_thing_path, summary_thing_path,
    time_in_state_thing_path, HealthState, ALERT_THING_PATH, AUDIT_THING_PATH, OBSERVER_CAPACITY,
    STALE_THING_PATH, SUMMARY_THING_PATH, TIME_IN_STATE_THING_PATH,
};
pub use config::{
    AuditFlowConfig, AuditRoomConfig, BatteryConfig, HealthConfig, StateTrackerConfig, WatchConfig,
    DEFAULT_EVALUATE_INTERVAL_MS, DEFAULT_LOW_BATTERY_PERCENT, DEFAULT_OWNED_PREFIX,
    DEFAULT_STALE_AFTER_SECS, DEFAULT_TIME_IN_STATE_MILESTONES_SECS, MAX_AUDITED_PATHS,
    MAX_AUDIT_FLOWS, MAX_AUDIT_ROOMS, MAX_BATTERIES, MAX_BATTERY_QUANTITY, MAX_BATTERY_TYPE_LEN,
    MAX_EVALUATE_INTERVAL_MS, MAX_ID_LEN, MAX_NAME_LEN, MAX_PATH_LEN, MAX_STALE_AFTER_SECS,
    MAX_STATE_TRACKERS, MAX_TIME_IN_STATE_MILESTONES, MAX_WATCHED_THINGS,
};
pub use core::{
    battery_low_from_payload, battery_percent_from_payload, battery_reading_from_payload,
    state_key_from_payload, BatteryReading, BatterySnapshot, HealthAuditorReducer, HealthOutput,
};
pub use error::{HealthError, HealthResult};
pub use schemas::{
    all_schemas, battery_alert_name, battery_alert_schema, battery_level_name,
    battery_replaced_request_name, battery_replaced_request_schema, battery_summary_name,
    battery_summary_schema, emitted_schema_names, health_audit_name, health_audit_schema,
    health_stale_name, health_stale_schema, health_time_in_state_name, health_time_in_state_schema,
    AuditedSourceKind, BatteryAlert, BatteryAlertKind, BatteryReplacedRequest,
    BatteryReplacedResponse, BatteryShoppingItem, BatterySummary, BatterySummaryEntry,
    DanglingTarget, HealthAudit, HealthStale, HealthTimeInState, StaleState,
};
