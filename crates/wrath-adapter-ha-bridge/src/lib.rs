//! `wrath-adapter-ha-bridge`: Clean-room Home Assistant WebSocket bridge Adapter for Wrath.
//!
//! Connects to any existing Home Assistant instance over its public WebSocket API
//! (`/api/websocket`, documented at <https://developers.home-assistant.io/docs/api/websocket/>)
//! and projects remote states, live `state_changed` streams, and `call_service` actions
//! into native Wrath Things, Paths, Schemas, Events, Routes, and Grants — strictly over
//! `wrath-core`'s hardened public `Adapter` + `AdapterContext` API.

pub mod adapter;
pub mod error;
pub mod migration;
pub mod mock;
pub mod projection;
pub mod protocol;
pub mod schemas;
pub mod transport;

pub use adapter::{
    is_request_expired, read_local_snapshot, validate_ws_url_against_egress, BridgeStatus,
    HaBridgeAdapter, HaBridgeConfig, HaSnapshot, ReconnectPolicy, SecretResolver, SecretToken,
    StaticSecretResolver,
};
pub use error::BridgeError;
pub use migration::{HaMigrationReport, WrathSupport};
pub use projection::{
    build_thing_path, build_thing_path_with_leaf, celsius_to_ha_unit,
    detect_state_temperature_unit, is_controllable_domain, is_room_relevant_domain,
    light_supports_brightness, normalize_temperature_celsius, project_ha_state,
    project_ha_state_with_context, resolve_leaf_segment, sanitize_path_segment, schemas_for_state,
    service_confirmation_payload, should_bridge_entity, slugify_friendly_name, stable_ha_key,
    strip_sensitive_fields, translate_request_to_service, translate_request_to_service_with_unit,
    HaDomain, HaServiceCall, ProjectedFact, TemperatureUnit,
};
pub use protocol::{
    HaApiError, HaAreaRecord, HaClientMessage, HaConfigRecord, HaContext, HaDeviceItem,
    HaEventEnvelope, HaRegistryItem, HaServerMessage, HaServiceTarget, HaStateChangedData,
    HaStateObject, HaUnitSystem,
};
pub use schemas::{
    accepted_schema_names, emitted_schema_names, register_standard_schemas, schema_brightness,
    schema_cover, schema_ha_confirmation, schema_ha_error, schema_humidity, schema_lock,
    schema_motion, schema_state, schema_switch, schema_temperature, schema_thermostat,
    standard_schemas,
};
pub use transport::{TungsteniteTransport, WsConnection, WsTransport};
