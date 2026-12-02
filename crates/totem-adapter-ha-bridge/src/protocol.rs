//! Clean-room wire protocol types for Home Assistant's public WebSocket API (`/api/websocket`).
//!
//! Protocol specification reference:
//! <https://developers.home-assistant.io/docs/api/websocket/>
//!
//! Wire-format JSON field names required by the remote Home Assistant server are isolated
//! to `serde` attributes inside this module so the rest of the crate uses Totem vocabulary.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Outbound JSON frames sent from the Totem bridge Adapter to a Home Assistant WebSocket endpoint.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum HaClientMessage {
    /// Authenticate after receiving `auth_required`.
    #[serde(rename = "auth")]
    Auth { access_token: String },

    /// Request instance configuration (`get_config`) including `unit_system.temperature`.
    #[serde(rename = "get_config")]
    GetConfig { id: u64 },

    /// Request the current snapshot of all states (`get_states`).
    #[serde(rename = "get_states")]
    GetStates { id: u64 },

    /// Request the remote registry listing (`config/entity_registry/list`) for stable unique IDs and areas.
    #[serde(rename = "config/entity_registry/list")]
    RegistryList { id: u64 },

    /// Request the remote area registry (`config/area_registry/list`) for Path hierarchy.
    #[serde(rename = "config/area_registry/list")]
    AreaRegistryList { id: u64 },

    /// Request the remote device registry (`config/device_registry/list`) for device-level areas and names.
    #[serde(rename = "config/device_registry/list")]
    DeviceRegistryList { id: u64 },

    /// Subscribe to live remote bus events (typically `state_changed`).
    #[serde(rename = "subscribe_events")]
    SubscribeEvents {
        id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_type: Option<String>,
    },

    /// Invoke a Home Assistant domain service correlated by monotonically increasing `id`.
    #[serde(rename = "call_service")]
    CallService {
        id: u64,
        domain: String,
        service: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_data: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<HaServiceTarget>,
    },

    /// Keepalive ping message.
    #[serde(rename = "ping")]
    Ping { id: u64 },
}

impl fmt::Debug for HaClientMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auth { .. } => f
                .debug_struct("Auth")
                .field("access_token", &"[REDACTED]")
                .finish(),
            Self::GetConfig { id } => f.debug_struct("GetConfig").field("id", id).finish(),
            Self::GetStates { id } => f.debug_struct("GetStates").field("id", id).finish(),
            Self::RegistryList { id } => f.debug_struct("RegistryList").field("id", id).finish(),
            Self::AreaRegistryList { id } => {
                f.debug_struct("AreaRegistryList").field("id", id).finish()
            }
            Self::DeviceRegistryList { id } => {
                f.debug_struct("DeviceRegistryList").field("id", id).finish()
            }
            Self::SubscribeEvents { id, event_type } => f
                .debug_struct("SubscribeEvents")
                .field("id", id)
                .field("event_type", event_type)
                .finish(),
            Self::CallService {
                id,
                domain,
                service,
                service_data,
                target,
            } => f
                .debug_struct("CallService")
                .field("id", id)
                .field("domain", domain)
                .field("service", service)
                .field("service_data", &service_data.as_ref().map(|_| "[REDACTED_OR_DATA]"))
                .field("target", target)
                .finish(),
            Self::Ping { id } => f.debug_struct("Ping").field("id", id).finish(),
        }
    }
}

/// Target selector for a Home Assistant `call_service` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaServiceTarget {
    #[serde(rename = "entity_id")]
    pub ha_id: String,
}

/// Inbound JSON frames sent from a Home Assistant WebSocket endpoint to the bridge Adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum HaServerMessage {
    #[serde(rename = "auth_required")]
    AuthRequired {
        #[serde(default)]
        ha_version: Option<String>,
    },

    #[serde(rename = "auth_ok")]
    AuthOk {
        #[serde(default)]
        ha_version: Option<String>,
    },

    #[serde(rename = "auth_invalid")]
    AuthInvalid { message: String },

    #[serde(rename = "result")]
    Result {
        id: u64,
        success: bool,
        #[serde(default)]
        result: Option<Value>,
        #[serde(default)]
        error: Option<HaApiError>,
    },

    #[serde(rename = "event")]
    Event { id: u64, event: HaEventEnvelope },

    #[serde(rename = "pong")]
    Pong { id: u64 },
}

/// Subset of Home Assistant `get_config` response used for unit normalization.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaConfigRecord {
    #[serde(default)]
    pub unit_system: Option<HaUnitSystem>,
}

/// Unit system configuration returned inside Home Assistant `get_config`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaUnitSystem {
    #[serde(default)]
    pub temperature: Option<String>,
}

/// Structured error returned inside a Home Assistant `result` frame when `success == false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaApiError {
    pub code: String,
    pub message: String,
}

/// Event wrapper inside a Home Assistant `event` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaEventEnvelope {
    pub event_type: String,
    pub data: Value,
    #[serde(default)]
    pub time_fired: Option<String>,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub context: Option<HaContext>,
}

/// Context metadata attached to Home Assistant state snapshots and events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaContext {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
}

/// Wire representation of one Home Assistant state snapshot (`<domain>.<object_id>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaStateObject {
    #[serde(rename = "entity_id")]
    pub ha_id: String,
    pub state: String,
    #[serde(default)]
    pub attributes: Map<String, Value>,
    #[serde(default)]
    pub last_changed: Option<String>,
    #[serde(default)]
    pub last_updated: Option<String>,
    #[serde(default)]
    pub context: Option<HaContext>,
}

impl HaStateObject {
    /// Creates a minimal state snapshot for testing or construction.
    pub fn new(ha_id: impl Into<String>, state: impl Into<String>, attributes: Value) -> Self {
        let map = match attributes {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        Self {
            ha_id: ha_id.into(),
            state: state.into(),
            attributes: map,
            last_changed: None,
            last_updated: None,
            context: None,
        }
    }

    /// Returns the Home Assistant domain prefix before `.` (e.g. `"light"`).
    pub fn domain(&self) -> Option<&str> {
        self.ha_id.split_once('.').map(|(d, _)| d)
    }

    /// Returns the object suffix after `.` (e.g. `"kitchen_ceiling"`).
    pub fn object_id(&self) -> Option<&str> {
        self.ha_id.split_once('.').map(|(_, o)| o)
    }

    /// Returns a string attribute value by key if present.
    pub fn attr_str(&self, key: &str) -> Option<&str> {
        self.attributes.get(key).and_then(Value::as_str)
    }

    /// Returns a numeric attribute value as `f64` if present.
    pub fn attr_f64(&self, key: &str) -> Option<f64> {
        self.attributes.get(key).and_then(Value::as_f64)
    }
}

/// Payload inside a Home Assistant `state_changed` event envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaStateChangedData {
    #[serde(rename = "entity_id")]
    pub ha_id: String,
    #[serde(default)]
    pub old_state: Option<HaStateObject>,
    #[serde(default)]
    pub new_state: Option<HaStateObject>,
}

/// One record returned by `config/entity_registry/list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaRegistryItem {
    #[serde(rename = "entity_id")]
    pub ha_id: String,
    #[serde(default)]
    pub unique_id: Option<String>,
    #[serde(default)]
    pub area_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub original_name: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub disabled_by: Option<Value>,
    #[serde(default)]
    pub entity_category: Option<String>,
    #[serde(default)]
    pub hidden_by: Option<Value>,
}

impl HaRegistryItem {
    /// Returns `true` when this entity is hidden by the user or integration in Home Assistant.
    pub fn is_hidden(&self) -> bool {
        self.hidden_by.as_ref().is_some_and(|v| !v.is_null())
    }

    /// Returns `true` when this entity is categorized as `"diagnostic"` or `"config"` in HA.
    pub fn is_diagnostic_or_config(&self) -> bool {
        self.entity_category.as_deref().is_some_and(|cat| {
            let trimmed = cat.trim();
            trimmed.eq_ignore_ascii_case("diagnostic") || trimmed.eq_ignore_ascii_case("config")
        })
    }
}

/// One record returned by `config/device_registry/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaDeviceItem {
    pub id: String,
    #[serde(default)]
    pub area_id: Option<String>,
    #[serde(default)]
    pub name_by_user: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

/// One record returned by `config/area_registry/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaAreaRecord {
    pub area_id: String,
    pub name: String,
}
