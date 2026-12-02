//! `totem-adapter-diagnostics`: a removable, strictly passive liveness watchdog and
//! redacted diagnostics exporter for Totem.
//!
//! The adapter watches the event stream, remembers when each Thing was last seen, and
//! reports health. It never acts on other adapters and never writes their state:
//!
//! - **Passive observer only.** It subscribes to facts on `/**` as an observer, so it is
//!   never a Request handler for anybody else's Things. It emits its own health facts and
//!   answers exactly one Request schema of its own (`diagnostics.export.request@1`).
//! - **Liveness.** [`liveness::LivenessTracker`] keeps `last_seen` per subject Thing and
//!   classifies it as `online`, `stale` or `offline`. A `device.health@1` fact is emitted for
//!   every state change, including the first observation and the recovery back to `online`, and
//!   a retained `system.health@1` fact carries bus and system telemetry. `device.health@1` is
//!   deliberately non-retained: every subject shares one health Thing, so retention could only
//!   keep the last subject that changed; the retained `system.health@1` fact and the export
//!   request are the snapshot surfaces.
//! - **Support bundle.** [`bundle::build_bundle`] assembles a deterministic JSON bundle from
//!   an explicit allowlist of metadata fields. Event payloads are never copied into it.
//! - **Secrets never leave.** Every string in the bundle passes through [`redact::redact_text`]
//!   and the whole document through [`redact::redact_value`]. The exporter fails closed: if
//!   [`redact::contains_secret_like`] still matches the produced JSON, nothing is emitted, and
//!   the response carries exactly the document that was checked.
//! - **Ephemeral schemas are never observed.** Facts of an `ephemeral` schema are skipped, so
//!   their paths and activity timing never reach a health fact, a counter or a bundle.
//!
//! # RULES.md compliance
//!
//! - **Adapter first (rule 1).** This crate is an ordinary adapter built only from the public
//!   `totem-adapter-sdk` / `totem-core` API; there is no privileged path for it.
//! - **Removable, but never locked out (rule 2).** Removing this adapter removes health facts
//!   and support bundles and nothing else; the core and every other adapter keep working.
//! - **Act through requests (rule 3).** It writes no other adapter's state. Its only inbound
//!   control surface is its own `diagnostics.export.request@1` Request.
//! - **Everything is observable, except what must not be kept (rule 4).** Health changes are
//!   emitted as facts; secrets are never carried by an event and never exported.
//! - **Push or pull is hidden (rule 5).** Health facts are produced identically whether a
//!   source pushes or is polled; nothing downstream can tell.
//! - **The core stores nothing (rule 6).** All tracking state lives in this adapter's memory.
//! - **Permissions are grants (rule 7).** Its manifest declares a `/**` receive grant for the
//!   passive observer and no network egress at all.
//! - **Clean room (rule 11).** All code here is original; no code was copied from any other
//!   project.
//! - **Public by default (rule 12).** The bundle carries no secrets, no tokens and no host file
//!   paths. It does carry Totem paths, schema names and Thing identifiers, which are chosen by
//!   the operator and may name people, rooms or devices, so the bundle is not free of personal
//!   data. A receive grant on the health Thing, or a grant to send the export request, discloses
//!   bus-wide path metadata and must be treated as sensitive. The schema name `device.health@1`
//!   is a deliberate exception to rule 10's vocabulary, recorded in [`schemas`].
//!
//! # Modules
//!
//! - [`adapter`]: the [`adapter::DiagnosticsConfig`] / [`adapter::DiagnosticsState`] pair and
//!   [`adapter::build_diagnostics_app`], which wires schemas, Things, grants, the observer loop,
//!   the evaluate loop and the export Request handler.
//! - [`bundle`]: the deterministic, secret-free support bundle and its fail-closed serializer.
//! - [`error`]: [`error::DiagnosticsError`] and its `adapter.error@1` code mapping.
//! - [`liveness`]: per-Thing `last_seen` tracking and `online` / `stale` / `offline` policy.
//! - [`redact`]: the strict secret redactor and its self-check detector.
//! - [`schemas`]: `device.health@1`, `system.health@1`, `diagnostics.export.request@1`
//!   descriptors and typed payloads.
//! - [`telemetry`]: bounded bus telemetry counters and distinct-path/schema sets.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod adapter;
pub mod bundle;
pub mod error;
pub mod liveness;
pub mod redact;
pub mod schemas;
pub mod telemetry;

pub use adapter::{
    build_diagnostics_app, DiagnosticsConfig, DiagnosticsState, DEFAULT_OWNED_PREFIX,
    EVALUATE_INTERVAL_MS, HEALTH_THING_PATH, MAX_BUNDLE_BYTES, OBSERVER_CAPACITY,
    SYSTEM_THING_PATH,
};
pub use bundle::{build_bundle, DiagnosticsBundle, RedactionReport, BUNDLE_VERSION};
pub use error::{DiagnosticsError, DiagnosticsResult};
pub use liveness::{HealthState, LivenessPolicy, LivenessTracker, SubjectHealth};
pub use redact::{contains_secret_like, is_sensitive_key, redact_text, redact_value, REDACTED};
pub use schemas::{
    device_health_name, device_health_schema, diagnostics_export_request_name,
    diagnostics_export_request_schema, system_health_name, system_health_schema, DeviceHealth,
    DiagnosticsExportRequest, DiagnosticsExportResponse, SystemHealth,
};
pub use telemetry::{BusTelemetry, TelemetryCollector, TelemetryKind};
