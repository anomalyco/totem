//! Clean-room wire types for the Z-Wave JS Server WebSocket protocol (default port 3000).
//!
//! Read and re-implemented from the public Z-Wave JS Server protocol documentation:
//!
//! - Server introduction: <https://zwave-js.github.io/node-zwave-js/#/z-wave-js-server/introduction>
//! - Server message schema: <https://zwave-js.github.io/node-zwave-js/#/z-wave-js-server/schema>
//! - Command Class overview: <https://zwave-js.github.io/node-zwave-js/#/api/CCs/index>
//! - Device class reference: <https://zwave-js.github.io/node-zwave-js/#/api/node?id=deviceclass>
//!
//! Every external field name (`messageId`, `commandClass`, `valueId`, `nodeId`, ...) is
//! isolated to `serde` attributes inside this module. The rest of the crate speaks Totem
//! vocabulary: Adapters, Things, Paths, Schemas, Events, Routes, Grants.
//!
//! All parsing is total: malformed frames yield `None`/defaults instead of panicking, and
//! every numeric field is range-checked before it is used for arithmetic. Snapshot parsing
//! is *resilient per node and per value*: one malformed node or value is skipped with a
//! debug log instead of discarding the whole snapshot, while a structurally unusable
//! snapshot (`state` is not an object with a `nodes` array) is reported as an error so the
//! connection loop can retry instead of pretending the session synced.

use std::fmt;

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::controller::DskPin;

/// Command Class identifier for `Binary Switch` (`0x25`).
pub const CC_BINARY_SWITCH: u16 = 37;
/// Command Class identifier for `Multilevel Switch` (`0x26`), used by dimmers and shutters.
pub const CC_MULTILEVEL_SWITCH: u16 = 38;
/// Command Class identifier for `Multilevel Sensor` (`0x31`).
pub const CC_MULTILEVEL_SENSOR: u16 = 49;
/// Command Class identifier for `Thermostat Mode` (`0x40`).
pub const CC_THERMOSTAT_MODE: u16 = 64;
/// Command Class identifier for `Thermostat Setpoint` (`0x43`).
pub const CC_THERMOSTAT_SETPOINT: u16 = 67;
/// Command Class identifier for `Door Lock` (`0x62`).
pub const CC_DOOR_LOCK: u16 = 98;
/// Command Class identifier for `Barrier Operator` (`0x66`, garage doors and gates).
pub const CC_BARRIER_OPERATOR: u16 = 102;
/// Command Class identifier for `Window Covering` (`0x6A`, shutters and blinds).
pub const CC_WINDOW_COVERING: u16 = 106;
/// Command Class identifier for `Configuration` (`0x70`). Its values use numeric properties.
pub const CC_CONFIGURATION: u16 = 112;
/// Command Class identifier for `Notification` (`0x71`).
pub const CC_NOTIFICATION: u16 = 113;
/// Command Class identifier for the legacy `Lock` Command Class (`0x76`).
pub const CC_LEGACY_LOCK: u16 = 118;

/// `Door Lock` `currentMode`/`targetMode` value for a fully secured (locked) bolt.
pub const DOOR_LOCK_SECURED: u8 = 255;
/// `Door Lock` `currentMode`/`targetMode` value for an unsecured (unlocked) bolt.
pub const DOOR_LOCK_UNSECURED: u8 = 0;
/// `Door Lock` `currentMode` value meaning the bolt is jammed or otherwise failed.
pub const DOOR_LOCK_JAMMED: u8 = 254;

/// Generic device class key for `Entry Control` (`0x40`): gates, barriers and access control.
pub const GENERIC_TYPE_ENTRY_CONTROL: u32 = 0x40;
/// Generic device class key for `Switch Multilevel` (`0x11`).
pub const GENERIC_TYPE_SWITCH_MULTILEVEL: u32 = 0x11;
/// Specific `Switch Multilevel` device class keys that describe motor/position control.
pub const MOTOR_CONTROL_SPECIFIC_TYPES: [u32; 4] = [0x03, 0x05, 0x06, 0x07];
/// Lower-case device class label fragments that describe physical barriers or motor drives.
pub const BARRIER_LABEL_KEYWORDS: [&str; 8] = [
    "motor",
    "barrier",
    "shutter",
    "blind",
    "garage",
    "gate",
    "entry control",
    "lock",
];

/// Lowest Z-Wave JS Server schema version this Adapter understands.
pub const MIN_SUPPORTED_SCHEMA_VERSION: u32 = 0;
/// Highest Z-Wave JS Server schema version this Adapter understands.
pub const MAX_SUPPORTED_SCHEMA_VERSION: u32 = 40;

/// Maximum length of a single sanitized `Path` segment produced by [`sanitize_path_segment`].
pub const MAX_PATH_SEGMENT_LEN: usize = 64;

/// Errors raised while negotiating or interpreting the Z-Wave JS Server protocol.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    /// The server's supported schema window does not overlap this Adapter's window.
    #[error(
        "no compatible Z-Wave JS Server schema version: server supports {server_min}..={server_max}, adapter supports {adapter_min}..={adapter_max}"
    )]
    UnsupportedSchemaVersion {
        /// Lowest schema version the server accepts.
        server_min: u32,
        /// Highest schema version the server accepts.
        server_max: u32,
        /// Lowest schema version this Adapter supports.
        adapter_min: u32,
        /// Highest schema version this Adapter supports.
        adapter_max: u32,
    },
    /// A frame was structurally valid JSON but not a usable protocol message.
    #[error("malformed Z-Wave JS Server message: {0}")]
    Malformed(String),
}

/// Negotiates the schema version used for `initialize`.
///
/// Returns `min(MAX_SUPPORTED_SCHEMA_VERSION, server_max)`, and fails cleanly when the
/// server's window and this Adapter's window do not overlap (for example
/// `server.min_schema_version > max_supported`).
pub fn negotiate_schema_version(server_min: u32, server_max: u32) -> Result<u32, ProtocolError> {
    negotiate_schema_window(
        server_min,
        server_max,
        MIN_SUPPORTED_SCHEMA_VERSION,
        MAX_SUPPORTED_SCHEMA_VERSION,
    )
}

fn negotiate_schema_window(
    server_min: u32,
    server_max: u32,
    adapter_min: u32,
    adapter_max: u32,
) -> Result<u32, ProtocolError> {
    let incompatible = || ProtocolError::UnsupportedSchemaVersion {
        server_min,
        server_max,
        adapter_min,
        adapter_max,
    };

    if server_min > server_max {
        return Err(incompatible());
    }
    if server_min > adapter_max || server_max < adapter_min {
        return Err(incompatible());
    }

    let negotiated = adapter_max.min(server_max);
    if negotiated < server_min || negotiated < adapter_min {
        return Err(incompatible());
    }
    Ok(negotiated)
}

/// Sanitizes an arbitrary external identifier into a valid Totem `Path` segment.
///
/// The result is lowercase ASCII alphanumeric plus `-` and `_`, never empty, and at most
/// [`MAX_PATH_SEGMENT_LEN`] bytes long. Runs of unsupported characters collapse into a
/// single `-`, so untrusted protocol labels can never inject extra path structure.
pub fn sanitize_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_PATH_SEGMENT_LEN));
    let mut pending_dash = false;

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            pending_dash = false;
            if out.len() >= MAX_PATH_SEGMENT_LEN {
                break;
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            if pending_dash || out.is_empty() {
                continue;
            }
            pending_dash = true;
            if out.len() >= MAX_PATH_SEGMENT_LEN {
                break;
            }
            out.push('-');
        }
    }

    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

/// A Z-Wave value property: either a name or an integer identifier.
///
/// Real Z-Wave JS Servers serialize most properties as names (`"currentValue"`,
/// `"Air temperature"`) but `Configuration` (CC 112) and a few other Command Classes use
/// integer properties (`"property": 3`). Both forms are accepted here so a single numeric
/// property can never make the whole node snapshot unparseable.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ZwaveProperty {
    /// Named property, e.g. `"currentValue"` or `"Air temperature"`.
    Name(String),
    /// Integer property, e.g. `3` for Configuration parameter 3.
    Index(i64),
}

impl ZwaveProperty {
    /// Builds a named property.
    pub fn named(name: impl Into<String>) -> Self {
        Self::Name(name.into())
    }

    /// Builds an integer property.
    pub fn index(index: i64) -> Self {
        Self::Index(index)
    }

    /// Returns the property rendered as text (`3` becomes `"3"`).
    pub fn text(&self) -> String {
        match self {
            Self::Name(name) => name.clone(),
            Self::Index(index) => index.to_string(),
        }
    }

    /// Returns the property name when it is a string, or `None` for integer properties.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Name(name) => Some(name),
            Self::Index(_) => None,
        }
    }

    /// Returns `true` when this property is the named string `name`.
    pub fn is_named(&self, name: &str) -> bool {
        matches!(self, Self::Name(value) if value == name)
    }
}

impl fmt::Display for ZwaveProperty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::Index(index) => write!(f, "{index}"),
        }
    }
}

impl From<&str> for ZwaveProperty {
    fn from(value: &str) -> Self {
        Self::Name(value.to_string())
    }
}

impl From<String> for ZwaveProperty {
    fn from(value: String) -> Self {
        Self::Name(value)
    }
}

impl From<&String> for ZwaveProperty {
    fn from(value: &String) -> Self {
        Self::Name(value.clone())
    }
}

impl From<i64> for ZwaveProperty {
    fn from(value: i64) -> Self {
        Self::Index(value)
    }
}

impl From<u16> for ZwaveProperty {
    fn from(value: u16) -> Self {
        Self::Index(i64::from(value))
    }
}

impl From<u32> for ZwaveProperty {
    fn from(value: u32) -> Self {
        Self::Index(i64::from(value))
    }
}

impl Serialize for ZwaveProperty {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Name(name) => serializer.serialize_str(name),
            Self::Index(index) => serializer.serialize_i64(*index),
        }
    }
}

impl<'de> Deserialize<'de> for ZwaveProperty {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        match value {
            Value::String(name) => Ok(Self::Name(name)),
            Value::Number(number) => {
                if let Some(index) = number.as_i64() {
                    return Ok(Self::Index(index));
                }
                // Servers that serialize integer properties as floats (`3.0`) are still
                // accepted, but only when the value really is a whole number.
                if let Some(float) = number.as_f64() {
                    if float.is_finite() && float.fract() == 0.0 {
                        return Ok(Self::Index(float as i64));
                    }
                }
                Err(de::Error::custom(
                    "z-wave property number must be a whole number",
                ))
            }
            other => Err(de::Error::custom(format!(
                "unsupported z-wave property value: {other}"
            ))),
        }
    }
}

/// One device-class entry (`basic`, `generic` or `specific`).
///
/// Z-Wave JS Servers report these either as objects (`{ "key": 17, "label": "Switch
/// Multilevel" }`), as bare integers (`17`) or as bare labels (`"Switch Multilevel"`); all
/// three forms are accepted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZwaveClassEntry {
    /// Numeric device class key, when the server reported one.
    pub key: Option<u32>,
    /// Human-readable device class label, when the server reported one.
    pub label: Option<String>,
}

impl ZwaveClassEntry {
    /// Builds an entry from an optional key and label.
    pub fn new(key: Option<u32>, label: Option<String>) -> Self {
        Self { key, label }
    }

    /// Parses one raw device-class entry, never failing.
    pub fn from_value(value: &Value) -> Self {
        match value {
            Value::Number(number) => Self {
                key: number.as_u64().and_then(|raw| u32::try_from(raw).ok()),
                label: None,
            },
            Value::String(raw) => match raw.trim().parse::<u32>() {
                Ok(key) => Self {
                    key: Some(key),
                    label: None,
                },
                Err(_) => Self {
                    key: None,
                    label: Some(raw.clone()),
                },
            },
            Value::Object(map) => Self {
                key: map.get("key").and_then(|raw| value_to_u32(Some(raw))),
                label: map
                    .get("label")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
            },
            _ => Self::default(),
        }
    }

    /// Returns `true` when the label mentions a physical barrier or motor drive.
    fn label_mentions_barrier(&self) -> bool {
        self.label
            .as_deref()
            .map(str::to_lowercase)
            .is_some_and(|label| {
                BARRIER_LABEL_KEYWORDS
                    .iter()
                    .any(|keyword| label.contains(keyword))
            })
    }
}

impl Serialize for ZwaveClassEntry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct(
            "ZwaveClassEntry",
            usize::from(self.key.is_some()) + usize::from(self.label.is_some()),
        )?;
        if let Some(key) = self.key {
            state.serialize_field("key", &key)?;
        }
        if let Some(label) = &self.label {
            state.serialize_field("label", label)?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for ZwaveClassEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Ok(Self::from_value(&value))
    }
}

/// Z-Wave device class of a node: `basic` / `generic` / `specific`.
///
/// Used to recognise physical barriers and motor drives whose Command Classes alone would
/// otherwise look like an ordinary Multilevel Switch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZwaveDeviceClass {
    /// Basic device class.
    pub basic: Option<ZwaveClassEntry>,
    /// Generic device class.
    pub generic: Option<ZwaveClassEntry>,
    /// Specific device class.
    pub specific: Option<ZwaveClassEntry>,
}

impl ZwaveDeviceClass {
    /// Builds a device class from its parts.
    pub fn new(
        basic: Option<ZwaveClassEntry>,
        generic: Option<ZwaveClassEntry>,
        specific: Option<ZwaveClassEntry>,
    ) -> Self {
        Self {
            basic,
            generic,
            specific,
        }
    }

    /// Parses a raw device class, accepting the object form and bare integer/string forms.
    pub fn from_value(value: &Value) -> Self {
        match value {
            Value::Object(map) => Self {
                basic: map.get("basic").map(ZwaveClassEntry::from_value),
                generic: map.get("generic").map(ZwaveClassEntry::from_value),
                specific: map.get("specific").map(ZwaveClassEntry::from_value),
            },
            // A bare value describes the generic class; specific class stays unknown.
            other => Self {
                basic: None,
                generic: Some(ZwaveClassEntry::from_value(other)),
                specific: None,
            },
        }
    }

    /// Returns the generic device class key.
    pub fn generic_key(&self) -> Option<u32> {
        self.generic.as_ref().and_then(|entry| entry.key)
    }

    /// Returns the specific device class key.
    pub fn specific_key(&self) -> Option<u32> {
        self.specific.as_ref().and_then(|entry| entry.key)
    }

    /// Returns `true` when any part of the device class carries identity information.
    pub fn has_identity(&self) -> bool {
        [&self.basic, &self.generic, &self.specific]
            .into_iter()
            .flatten()
            .any(|entry| entry.key.is_some() || entry.label.is_some())
    }

    /// Returns `true` for entry-control, garage/gate and motor-driven covering devices.
    pub fn is_motor_or_barrier(&self) -> bool {
        if self.generic_key() == Some(GENERIC_TYPE_ENTRY_CONTROL) {
            return true;
        }
        if self.generic_key() == Some(GENERIC_TYPE_SWITCH_MULTILEVEL)
            && self
                .specific_key()
                .is_some_and(|specific| MOTOR_CONTROL_SPECIFIC_TYPES.contains(&specific))
        {
            return true;
        }
        [&self.basic, &self.generic, &self.specific]
            .into_iter()
            .flatten()
            .any(ZwaveClassEntry::label_mentions_barrier)
    }
}

impl Serialize for ZwaveDeviceClass {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct(
            "ZwaveDeviceClass",
            usize::from(self.basic.is_some())
                + usize::from(self.generic.is_some())
                + usize::from(self.specific.is_some()),
        )?;
        if let Some(basic) = &self.basic {
            state.serialize_field("basic", basic)?;
        }
        if let Some(generic) = &self.generic {
            state.serialize_field("generic", generic)?;
        }
        if let Some(specific) = &self.specific {
            state.serialize_field("specific", specific)?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for ZwaveDeviceClass {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Ok(Self::from_value(&value))
    }
}

/// Stable, comparable hardware identity of one Z-Wave node.
///
/// A node that is physically swapped for different hardware while reusing the same node id
/// produces a different fingerprint; the adapter then mints a brand-new `ThingId` so grants
/// pinned to the old identity can never silently transfer to the new device.
///
/// `firmware_version` is recorded for diagnostics but deliberately excluded from
/// [`HardwareFingerprint::conflicts_with`]: a firmware upgrade is not a hardware swap.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HardwareFingerprint {
    /// Manufacturer identifier (`manufacturerId`).
    pub manufacturer_id: Option<u32>,
    /// Manufacturer product type (`productType`).
    pub product_type: Option<u32>,
    /// Manufacturer product identifier (`productId`).
    pub product_id: Option<u32>,
    /// Firmware version string (`firmwareVersion`), diagnostic only.
    pub firmware_version: Option<String>,
    /// Device class of the node.
    pub device_class: Option<ZwaveDeviceClass>,
}

/// Comparable identity tuple: only fields the server actually reported.
type IdentityKey = (
    Option<u32>,
    Option<u32>,
    Option<u32>,
    Option<u32>,
    Option<u32>,
);

impl HardwareFingerprint {
    /// Returns `true` when the server reported at least one identity field.
    pub fn is_identified(&self) -> bool {
        self.identity_key().is_some()
    }

    fn identity_key(&self) -> Option<IdentityKey> {
        let key: IdentityKey = (
            self.manufacturer_id,
            self.product_type,
            self.product_id,
            self.device_class.as_ref().and_then(|dc| dc.generic_key()),
            self.device_class.as_ref().and_then(|dc| dc.specific_key()),
        );
        let identified = key.0.is_some()
            || key.1.is_some()
            || key.2.is_some()
            || key.3.is_some()
            || key.4.is_some();
        identified.then_some(key)
    }

    /// Returns `true` when both fingerprints identify hardware and the two disagree.
    ///
    /// A partial snapshot that omits the identity fields is *not* a hardware change: an
    /// unknown fingerprint never rotates a `ThingId`.
    pub fn conflicts_with(&self, other: &Self) -> bool {
        match (self.identity_key(), other.identity_key()) {
            (Some(mine), Some(theirs)) => mine != theirs,
            _ => false,
        }
    }
}

/// First inbound frame: identifies the server and its supported schema window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionMessage {
    /// Version string of the underlying Z-Wave driver.
    #[serde(
        rename = "driverVersion",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub driver_version: Option<String>,
    /// Version string of the Z-Wave JS Server itself.
    #[serde(
        rename = "serverVersion",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub server_version: Option<String>,
    /// Home ID of the Z-Wave network (not a secret, but never used as an identifier here).
    #[serde(rename = "homeId", default, skip_serializing_if = "Option::is_none")]
    pub home_id: Option<u64>,
    /// Lowest schema version the server accepts.
    #[serde(rename = "minSchemaVersion")]
    pub min_schema_version: u32,
    /// Highest schema version the server accepts.
    #[serde(rename = "maxSchemaVersion")]
    pub max_schema_version: u32,
}

impl VersionMessage {
    /// Returns a short, secret-free description of the server for logs.
    pub fn summary(&self) -> String {
        format!(
            "server {} / driver {} (schema {}..={})",
            self.server_version.as_deref().unwrap_or("unknown"),
            self.driver_version.as_deref().unwrap_or("unknown"),
            self.min_schema_version,
            self.max_schema_version
        )
    }
}

/// Correlated reply to an outbound command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResultMessage {
    /// Identifier of the command this reply answers.
    #[serde(rename = "messageId")]
    pub message_id: u64,
    /// `true` when the command succeeded.
    pub success: bool,
    /// Command-specific payload (`start_listening` carries the full state snapshot here).
    #[serde(default)]
    pub result: Option<Value>,
    /// Machine-readable failure code when `success` is `false`.
    #[serde(rename = "errorCode", default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Human-readable failure detail when `success` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Asynchronous push from the server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventMessage {
    /// The pushed event payload.
    pub event: ZwaveEvent,
}

/// One pushed server event (`value updated`, `node removed`, `notification`, ...).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZwaveEvent {
    /// Event source. Node-level pushes use `"node"`, controller pushes `"controller"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Event name, e.g. `"value updated"` or `"notification"`.
    pub event: String,
    /// Node that emitted the event.
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<u16>,
    /// Event-specific arguments, kept raw so a single malformed event can never
    /// abort the connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Value>,
    /// Every other top-level key, kept raw. Real servers send controller events flat
    /// (`requested`, `dsk`, `node`, `progress`, ...) and a node's `ready` event carries
    /// `nodeState` at the top level, not inside `args`.
    #[serde(flatten, skip_serializing_if = "Map::is_empty")]
    pub fields: Map<String, Value>,
}

impl ZwaveEvent {
    /// Returns argument `key`: from the event's top level, as real servers send controller
    /// events, or else from `args`.
    pub fn field(&self, key: &str) -> Option<&Value> {
        self.fields
            .get(key)
            .or_else(|| self.args.as_ref().and_then(|args| args.get(key)))
    }

    /// Returns `true` when this event came from a node rather than the controller.
    pub fn is_node_source(&self) -> bool {
        self.source.as_deref() == Some("node")
    }

    /// Parses the raw `args` object, returning `None` instead of failing on malformed data.
    pub fn parse_args(&self) -> Option<NodeValueArgs> {
        self.args
            .as_ref()
            .and_then(|raw| serde_json::from_value::<NodeValueArgs>(raw.clone()).ok())
    }

    /// Returns the node id from the envelope or, for controller events, from `args`
    /// (`args.nodeId`, or `node.nodeId` as real servers send `node removed`).
    pub fn node_id_or_args(&self) -> Option<u16> {
        self.node_id
            .or_else(|| self.parse_args().and_then(|args| args.node_id))
            .or_else(|| {
                self.field("node")
                    .and_then(|node| value_to_bounded_u16(node.get("nodeId")))
            })
    }

    /// Classifies the event name into the subset this Adapter projects.
    pub fn kind(&self) -> ZwaveEventKind {
        match self.event.as_str() {
            "value updated" => ZwaveEventKind::ValueUpdated,
            "value added" => ZwaveEventKind::ValueAdded,
            "notification" => ZwaveEventKind::Notification,
            "node removed" => ZwaveEventKind::NodeRemoved,
            "alive" => ZwaveEventKind::Alive,
            "dead" => ZwaveEventKind::Dead,
            _ => ZwaveEventKind::Other,
        }
    }
}

/// The node events this Adapter understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZwaveEventKind {
    /// A value changed (`value updated`).
    ValueUpdated,
    /// A new value appeared after interview (`value added`).
    ValueAdded,
    /// A Notification Command Class push.
    Notification,
    /// The controller removed the node from the network (`node removed`).
    NodeRemoved,
    /// The node is reachable.
    Alive,
    /// The node is unreachable.
    Dead,
    /// Any other event name, ignored.
    Other,
}

/// Arguments carried by node `value updated` / `value added` / `notification` events.
///
/// Every field is optional so a partially-populated push is projected as far as possible
/// instead of being dropped or panicking.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeValueArgs {
    /// Node the event refers to (controller events carry it in `args`).
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<u16>,
    /// Command Class of the value.
    #[serde(
        rename = "commandClass",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub command_class: Option<u16>,
    /// Human-readable Command Class name reported by the server.
    #[serde(
        rename = "commandClassName",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub command_class_name: Option<String>,
    /// Endpoint the value belongs to (`0` for the root endpoint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<u16>,
    /// Value property: a name (`"currentValue"`) or an integer (`3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub property: Option<ZwaveProperty>,
    /// Optional sub-key that disambiguates repeated properties (e.g. a setpoint key).
    #[serde(
        rename = "propertyKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub property_key: Option<Value>,
    /// New value after the change.
    #[serde(rename = "newValue", default, skip_serializing_if = "Option::is_none")]
    pub new_value: Option<Value>,
    /// Previous value before the change.
    #[serde(rename = "prevValue", default, skip_serializing_if = "Option::is_none")]
    pub prev_value: Option<Value>,
    /// Value metadata (unit, bounds, readability) when the server includes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<ZwaveValueMetadata>,
    /// Notification type (Notification Command Class pushes), also called `type`.
    #[serde(
        rename = "type",
        alias = "notificationType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub notification_type: Option<Value>,
    /// Notification event code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<Value>,
    /// Notification type label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Notification event label.
    #[serde(
        rename = "eventLabel",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub event_label: Option<String>,
    /// Raw notification parameters, forwarded verbatim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Value>,
}

impl NodeValueArgs {
    /// Returns the notification type as a bounded `u32`, if present and in range.
    pub fn notification_type_code(&self) -> Option<u32> {
        value_to_u32(self.notification_type.as_ref())
    }

    /// Returns the notification event code as a bounded `u32`, if present and in range.
    pub fn event_code(&self) -> Option<u32> {
        value_to_u32(self.event.as_ref())
    }

    /// Returns the endpoint, defaulting to the root endpoint `0`.
    pub fn endpoint_or_root(&self) -> u16 {
        self.endpoint.unwrap_or(0)
    }

    /// Returns the property rendered as text, if present.
    pub fn property_text(&self) -> Option<String> {
        self.property.as_ref().map(ZwaveProperty::text)
    }

    /// Returns `true` when the property is the named string `name`.
    pub fn property_is(&self, name: &str) -> bool {
        self.property
            .as_ref()
            .is_some_and(|property| property.is_named(name))
    }
}

fn value_to_u32(raw: Option<&Value>) -> Option<u32> {
    let number = raw?.as_u64()?;
    u32::try_from(number).ok()
}

fn value_to_bounded_u16(raw: Option<&Value>) -> Option<u16> {
    let raw = raw?;
    match raw {
        Value::Number(number) => number.as_u64().and_then(|value| u16::try_from(value).ok()),
        Value::String(text) => text.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn value_to_bounded_u32(raw: Option<&Value>) -> Option<u32> {
    let raw = raw?;
    match raw {
        Value::Number(number) => number.as_u64().and_then(|value| u32::try_from(value).ok()),
        Value::String(text) => text.trim().parse::<u32>().ok(),
        _ => None,
    }
}

/// Metadata attached to a Z-Wave value by the server.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ZwaveValueMetadata {
    /// Unit string such as `"°C"`, `"°F"` or `"%"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Display label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Longer description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Value type name (`"number"`, `"boolean"`, `"string"`, ...).
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
    /// Whether the value can be written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writeable: Option<bool>,
    /// Whether the value can be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readable: Option<bool>,
    /// Declared minimum, if numeric.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    /// Declared maximum, if numeric.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    /// Optional state mapping reported by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub states: Option<Value>,
}

impl ZwaveValueMetadata {
    /// Returns the unit string when present and non-empty.
    pub fn unit_str(&self) -> Option<&str> {
        self.unit.as_deref().filter(|unit| !unit.is_empty())
    }

    /// Returns `true` when the unit denotes degrees Fahrenheit.
    pub fn is_fahrenheit(&self) -> bool {
        self.unit_str()
            .is_some_and(|unit| unit.contains('F') || unit.contains('f'))
    }

    /// Returns the declared bounds only when both are finite and ordered.
    pub fn finite_bounds(&self) -> Option<(f64, f64)> {
        let min = self.min?;
        let max = self.max?;
        if !min.is_finite() || !max.is_finite() || min > max {
            return None;
        }
        Some((min, max))
    }
}

/// Full state snapshot returned in the `start_listening` result.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ZwaveState {
    /// Every node known to the controller.
    pub nodes: Vec<ZwaveNode>,
}

impl ZwaveState {
    /// Parses a `start_listening` state payload, skipping malformed nodes individually.
    ///
    /// Returns an error only when the payload is structurally unusable (not an object with
    /// a `nodes` array), so the connection loop can retry instead of marking the session as
    /// synced with an empty projection.
    pub fn from_json(value: Value) -> Result<Self, ProtocolError> {
        let Value::Object(mut object) = value else {
            return Err(ProtocolError::Malformed(
                "state snapshot is not a JSON object".to_string(),
            ));
        };
        let nodes = match object.remove("nodes") {
            Some(Value::Array(nodes)) => nodes,
            Some(_) => {
                return Err(ProtocolError::Malformed(
                    "state snapshot 'nodes' is not an array".to_string(),
                ))
            }
            None => {
                return Err(ProtocolError::Malformed(
                    "state snapshot has no 'nodes' array".to_string(),
                ))
            }
        };

        let mut parsed = Vec::with_capacity(nodes.len());
        for (index, raw) in nodes.into_iter().enumerate() {
            match ZwaveNode::from_json(raw) {
                Ok(node) => parsed.push(node),
                Err(err) => tracing::debug!(
                    index,
                    error = %err,
                    "skipping malformed z-wave node in the state snapshot"
                ),
            }
        }
        Ok(Self { nodes: parsed })
    }
}

impl<'de> Deserialize<'de> for ZwaveState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Self::from_json(value).map_err(de::Error::custom)
    }
}

/// One node in the state snapshot.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ZwaveNode {
    /// Z-Wave node identifier. Node `1` is always the controller.
    pub node_id: u16,
    /// User-assigned node name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// User-assigned location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Node status code reported by the controller (any integer, kept leniently).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Whether the node has completed interview.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
    /// Manufacturer identifier (`manufacturerId`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer_id: Option<u32>,
    /// Manufacturer product type (`productType`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_type: Option<u32>,
    /// Manufacturer product identifier (`productId`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_id: Option<u32>,
    /// Firmware version string (`firmwareVersion`), diagnostic only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_version: Option<String>,
    /// Device class reported for the node, in object or bare form.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_class: Option<ZwaveDeviceClass>,
    /// Command Classes supported by the node (node-wide, not per endpoint).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub command_classes: Vec<u16>,
    /// Every value exposed by this node across all endpoints.
    pub values: Vec<ZwaveValue>,
}

impl ZwaveNode {
    /// Parses one raw node, skipping malformed values individually.
    pub fn from_json(value: Value) -> Result<Self, ProtocolError> {
        let Value::Object(mut map) = value else {
            return Err(ProtocolError::Malformed("node is not a JSON object".into()));
        };
        let node_id = map
            .get("nodeId")
            .and_then(|raw| value_to_bounded_u16(Some(raw)))
            .ok_or_else(|| ProtocolError::Malformed("node has no usable 'nodeId'".into()))?;

        let name = map
            .remove("name")
            .and_then(|raw| raw.as_str().map(ToString::to_string));
        let location = map
            .remove("location")
            .and_then(|raw| raw.as_str().map(ToString::to_string));
        let status = map
            .remove("status")
            .and_then(|raw| value_to_bounded_u16(Some(&raw)));
        let ready = map.remove("ready").and_then(|raw| match raw {
            Value::Bool(flag) => Some(flag),
            Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            },
            Value::Number(number) => number.as_u64().map(|value| value != 0),
            _ => None,
        });
        let manufacturer_id = map
            .remove("manufacturerId")
            .and_then(|raw| value_to_bounded_u32(Some(&raw)));
        let product_type = map
            .remove("productType")
            .and_then(|raw| value_to_bounded_u32(Some(&raw)));
        let product_id = map
            .remove("productId")
            .and_then(|raw| value_to_bounded_u32(Some(&raw)));
        let firmware_version = map.remove("firmwareVersion").and_then(|raw| match raw {
            Value::String(text) => Some(text),
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        });
        let device_class = map
            .remove("deviceClass")
            .map(|raw| ZwaveDeviceClass::from_value(&raw));

        let mut command_classes = Vec::new();
        if let Some(Value::Array(entries)) = map.remove("commandClasses") {
            for entry in entries {
                let parsed = match &entry {
                    Value::Object(inner) => inner
                        .get("id")
                        .or_else(|| inner.get("key"))
                        .and_then(|raw| value_to_bounded_u16(Some(raw))),
                    other => value_to_bounded_u16(Some(other)),
                };
                if let Some(command_class) = parsed {
                    command_classes.push(command_class);
                }
            }
        }

        let mut values = Vec::new();
        if let Some(Value::Array(entries)) = map.remove("values") {
            for (index, raw) in entries.into_iter().enumerate() {
                match serde_json::from_value::<ZwaveValue>(raw) {
                    Ok(value) => values.push(value),
                    Err(err) => tracing::debug!(
                        node_id,
                        index,
                        error = %err,
                        "skipping malformed z-wave value in the state snapshot"
                    ),
                }
            }
        }

        Ok(Self {
            node_id,
            name,
            location,
            status,
            ready,
            manufacturer_id,
            product_type,
            product_id,
            firmware_version,
            device_class,
            command_classes,
            values,
        })
    }

    /// Returns `true` for the controller node (`0` or `1`), which is never projected.
    pub fn is_controller(&self) -> bool {
        self.node_id <= 1
    }

    /// Returns the values on `endpoint`.
    pub fn values_on_endpoint(&self, endpoint: u16) -> Vec<&ZwaveValue> {
        self.values
            .iter()
            .filter(|value| value.endpoint.unwrap_or(0) == endpoint)
            .collect()
    }

    /// Returns the hardware identity of this node.
    pub fn hardware_fingerprint(&self) -> HardwareFingerprint {
        HardwareFingerprint {
            manufacturer_id: self.manufacturer_id,
            product_type: self.product_type,
            product_id: self.product_id,
            firmware_version: self.firmware_version.clone(),
            device_class: self.device_class.clone(),
        }
    }

    /// Returns `true` when any endpoint of this node exposes the Door Lock Command Class.
    pub fn has_door_lock(&self) -> bool {
        self.command_classes.contains(&CC_DOOR_LOCK)
            || self
                .values
                .iter()
                .any(|value| value.command_class == Some(CC_DOOR_LOCK))
    }

    /// Returns `true` when the node's device class describes a barrier or motor drive.
    pub fn is_motor_or_barrier(&self) -> bool {
        self.device_class
            .as_ref()
            .is_some_and(ZwaveDeviceClass::is_motor_or_barrier)
    }
}

impl<'de> Deserialize<'de> for ZwaveNode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Self::from_json(value).map_err(de::Error::custom)
    }
}

/// One value exposed by a node.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ZwaveValue {
    /// Command Class of the value.
    #[serde(
        rename = "commandClass",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub command_class: Option<u16>,
    /// Endpoint the value belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<u16>,
    /// Value property: a name (`"currentValue"`) or an integer (`3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub property: Option<ZwaveProperty>,
    /// Optional sub-key disambiguating repeated properties.
    #[serde(
        rename = "propertyKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub property_key: Option<Value>,
    /// Current value.
    #[serde(default)]
    pub value: Option<Value>,
    /// Value metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<ZwaveValueMetadata>,
}

impl ZwaveValue {
    /// Builds a value record for tests and for server snapshots.
    pub fn new(command_class: u16, endpoint: u16, property: impl Into<ZwaveProperty>) -> Self {
        Self {
            command_class: Some(command_class),
            endpoint: Some(endpoint),
            property: Some(property.into()),
            property_key: None,
            value: None,
            metadata: None,
        }
    }

    /// Builder helper setting the current value.
    pub fn with_value(mut self, value: Value) -> Self {
        self.value = Some(value);
        self
    }

    /// Builder helper setting the property.
    pub fn with_property(mut self, property: impl Into<ZwaveProperty>) -> Self {
        self.property = Some(property.into());
        self
    }

    /// Builder helper setting the property key.
    pub fn with_property_key(mut self, key: Value) -> Self {
        self.property_key = Some(key);
        self
    }

    /// Builder helper setting the value metadata.
    pub fn with_metadata(mut self, metadata: ZwaveValueMetadata) -> Self {
        self.metadata = Some(metadata);
        self
    }

    /// Returns the endpoint, defaulting to the root endpoint `0`.
    pub fn endpoint_or_root(&self) -> u16 {
        self.endpoint.unwrap_or(0)
    }

    /// Returns the property rendered as text, if present.
    pub fn property_text(&self) -> Option<String> {
        self.property.as_ref().map(ZwaveProperty::text)
    }

    /// Returns `true` when the property is the named string `name`.
    pub fn property_is(&self, name: &str) -> bool {
        self.property
            .as_ref()
            .is_some_and(|property| property.is_named(name))
    }

    /// Builds the addressing triple for this value.
    pub fn value_id(&self) -> Option<ZwaveValueId> {
        Some(ZwaveValueId::with_property_key(
            self.command_class?,
            self.endpoint_or_root(),
            self.property.clone()?,
            self.property_key.clone(),
        ))
    }

    /// Returns `true` when both values address the same (node-local) value.
    pub fn same_id(&self, other: &ZwaveValue) -> bool {
        self.command_class == other.command_class
            && self.endpoint_or_root() == other.endpoint_or_root()
            && self.property == other.property
            && self.property_key == other.property_key
    }

    /// Returns a finite `f64` payload, rejecting NaN/inf and non-numbers.
    pub fn as_f64(&self) -> Option<f64> {
        let number = self.value.as_ref()?.as_f64()?;
        number.is_finite().then_some(number)
    }

    /// Returns an integer payload, rejecting non-integers and out-of-range numbers.
    pub fn as_i64(&self) -> Option<i64> {
        let raw = self.value.as_ref()?;
        if let Some(integer) = raw.as_i64() {
            return Some(integer);
        }
        // Servers that serialize integers as floats (for example `255.0`) are still
        // accepted, but only when the value really is a whole number.
        let float = raw.as_f64()?;
        if !float.is_finite() || float.fract() != 0.0 || float.abs() > 9_007_199_254_740_992.0 {
            return None;
        }
        Some(float as i64)
    }

    /// Returns a boolean payload.
    pub fn as_bool(&self) -> Option<bool> {
        self.value.as_ref()?.as_bool()
    }

    /// Returns a string payload.
    pub fn as_str(&self) -> Option<&str> {
        self.value.as_ref()?.as_str()
    }

    /// Returns the metadata unit string, if any.
    pub fn unit(&self) -> Option<&str> {
        self.metadata.as_ref().and_then(|meta| meta.unit_str())
    }
}

/// Address of a single value: the tuple passed to `node.set_value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZwaveValueId {
    /// Command Class of the value.
    #[serde(rename = "commandClass")]
    pub command_class: u16,
    /// Endpoint the value belongs to.
    #[serde(default)]
    pub endpoint: u16,
    /// Value property: a name (`"targetValue"`) or an integer (`3`).
    pub property: ZwaveProperty,
    /// Optional sub-key disambiguating repeated properties.
    #[serde(
        rename = "propertyKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub property_key: Option<Value>,
}

impl ZwaveValueId {
    /// Builds a value address with no property key.
    pub fn new(command_class: u16, endpoint: u16, property: impl Into<ZwaveProperty>) -> Self {
        Self {
            command_class,
            endpoint,
            property: property.into(),
            property_key: None,
        }
    }

    /// Builds a value address with an optional property key.
    pub fn with_property_key(
        command_class: u16,
        endpoint: u16,
        property: impl Into<ZwaveProperty>,
        property_key: Option<Value>,
    ) -> Self {
        Self {
            command_class,
            endpoint,
            property: property.into(),
            property_key,
        }
    }
}

/// Outbound JSON frames sent from this Adapter to a Z-Wave JS Server.
///
/// `Debug` is safe to log: the DSK PIN of `controller.validate_dsk_and_enter_pin` is a
/// [`DskPin`], which redacts itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "command")]
pub enum ClientCommand {
    /// Announces the negotiated schema version.
    #[serde(rename = "initialize")]
    Initialize {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
        /// Negotiated schema version.
        #[serde(rename = "schemaVersion")]
        schema_version: u32,
    },
    /// Subscribes to live pushes and asks for the initial state snapshot.
    #[serde(rename = "start_listening")]
    StartListening {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
    },
    /// Writes a value on a node.
    #[serde(rename = "node.set_value")]
    SetValue {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
        /// Target node.
        #[serde(rename = "nodeId")]
        node_id: u16,
        /// Target value address.
        #[serde(rename = "valueId")]
        value_id: ZwaveValueId,
        /// Value to write.
        value: Value,
    },
    /// Puts the controller in inclusion mode.
    #[serde(rename = "controller.begin_inclusion")]
    BeginInclusion {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
        /// Inclusion options.
        options: InclusionOptionsWire,
    },
    /// Leaves inclusion mode (and abandons any pending grant or PIN prompt).
    #[serde(rename = "controller.stop_inclusion")]
    StopInclusion {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
    },
    /// Answers a `grant security classes` prompt.
    #[serde(rename = "controller.grant_security_classes")]
    GrantSecurityClasses {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
        /// The approved grant.
        #[serde(rename = "inclusionGrant")]
        inclusion_grant: InclusionGrantWire,
    },
    /// Answers a `validate dsk and enter pin` prompt. `Debug` never shows the PIN.
    #[serde(rename = "controller.validate_dsk_and_enter_pin")]
    ValidateDskAndEnterPin {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
        /// The five-digit PIN.
        pin: DskPin,
    },
    /// Cancels S2 bootstrapping while the server waits for a grant or a PIN (schema 40
    /// and later).
    #[serde(rename = "controller.cancel_secure_bootstrap_s2")]
    CancelSecureBootstrapS2 {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
        /// Z-Wave `KEXFailType` reported to the device.
        reason: u8,
    },
    /// Puts the controller in exclusion mode.
    #[serde(rename = "controller.begin_exclusion")]
    BeginExclusion {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
    },
    /// Leaves exclusion mode.
    #[serde(rename = "controller.stop_exclusion")]
    StopExclusion {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
    },
    /// Rebuilds routes for the whole network (schema 32 and later).
    #[serde(rename = "controller.begin_rebuilding_routes")]
    BeginRebuildingRoutes {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
        /// Rebuild options.
        options: RebuildRoutesOptionsWire,
    },
    /// Stops rebuilding routes (schema 32 and later).
    #[serde(rename = "controller.stop_rebuilding_routes")]
    StopRebuildingRoutes {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
    },
    /// Older servers' name for rebuilding routes.
    #[serde(rename = "controller.begin_healing_network")]
    BeginHealingNetwork {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
    },
    /// Older servers' name for stopping a route rebuild.
    #[serde(rename = "controller.stop_healing_network")]
    StopHealingNetwork {
        /// Monotonic command identifier used for correlation.
        #[serde(rename = "messageId")]
        message_id: u64,
    },
}

/// `options` of `controller.begin_inclusion`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionOptionsWire {
    /// Z-Wave JS `InclusionStrategy` code.
    pub strategy: u8,
}

/// `inclusionGrant` of `controller.grant_security_classes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionGrantWire {
    /// Z-Wave JS `SecurityClass` codes being granted.
    #[serde(rename = "securityClasses")]
    pub security_classes: Vec<u8>,
    /// Whether the device authenticates itself.
    #[serde(rename = "clientSideAuth")]
    pub client_side_auth: bool,
}

/// `options` of `controller.begin_rebuilding_routes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebuildRoutesOptionsWire {
    /// Also rebuild routes for battery devices.
    #[serde(rename = "includeSleeping")]
    pub include_sleeping: bool,
}
impl ClientCommand {
    /// Builds an `initialize` command.
    pub fn initialize(message_id: u64, schema_version: u32) -> Self {
        Self::Initialize {
            message_id,
            schema_version,
        }
    }

    /// Builds a `start_listening` command.
    pub fn start_listening(message_id: u64) -> Self {
        Self::StartListening { message_id }
    }

    /// Builds a `node.set_value` command.
    pub fn set_value(message_id: u64, node_id: u16, value_id: ZwaveValueId, value: Value) -> Self {
        Self::SetValue {
            message_id,
            node_id,
            value_id,
            value,
        }
    }

    /// Returns the correlation identifier carried by this command.
    pub fn message_id(&self) -> u64 {
        match self {
            Self::Initialize { message_id, .. }
            | Self::StartListening { message_id }
            | Self::SetValue { message_id, .. }
            | Self::BeginInclusion { message_id, .. }
            | Self::StopInclusion { message_id }
            | Self::GrantSecurityClasses { message_id, .. }
            | Self::ValidateDskAndEnterPin { message_id, .. }
            | Self::CancelSecureBootstrapS2 { message_id, .. }
            | Self::BeginExclusion { message_id }
            | Self::StopExclusion { message_id }
            | Self::BeginRebuildingRoutes { message_id, .. }
            | Self::StopRebuildingRoutes { message_id }
            | Self::BeginHealingNetwork { message_id }
            | Self::StopHealingNetwork { message_id } => *message_id,
        }
    }
}

/// Parses one server frame, returning `None` for frames this Adapter cannot use.
pub fn parse_server_message(text: &str) -> Option<ServerMessage> {
    serde_json::from_str::<ServerMessage>(text).ok()
}

/// Any inbound server frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ServerMessage {
    /// Handshake frame announcing server and schema versions.
    #[serde(rename = "version")]
    Version(VersionMessage),
    /// Correlated reply to an outbound command.
    #[serde(rename = "result")]
    Result(ResultMessage),
    /// Asynchronous push.
    #[serde(rename = "event")]
    Event(EventMessage),
    /// Anything else, which is logged and ignored.
    #[serde(other)]
    Unsupported,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn schema_negotiation_picks_adapter_max_when_server_supports_it() {
        assert_eq!(
            negotiate_schema_version(0, MAX_SUPPORTED_SCHEMA_VERSION + 10).unwrap(),
            MAX_SUPPORTED_SCHEMA_VERSION
        );
        assert_eq!(negotiate_schema_version(0, 3).unwrap(), 3);
    }

    #[test]
    fn schema_negotiation_rejects_non_overlapping_windows() {
        assert!(negotiate_schema_version(MAX_SUPPORTED_SCHEMA_VERSION + 1, 100).is_err());
        assert!(negotiate_schema_version(50, 40).is_err());
        assert_eq!(
            negotiate_schema_version(5, 5).unwrap(),
            5,
            "a single shared version must negotiate cleanly"
        );
    }

    #[test]
    fn path_segments_are_sanitized() {
        assert_eq!(sanitize_path_segment("Front Door"), "front-door");
        assert_eq!(sanitize_path_segment("../../etc/passwd"), "etc-passwd");
        assert_eq!(sanitize_path_segment("node_5"), "node_5");
        assert_eq!(sanitize_path_segment(""), "unknown");
        assert_eq!(sanitize_path_segment("***"), "unknown");
        assert_eq!(
            sanitize_path_segment(&"a".repeat(200)).len(),
            MAX_PATH_SEGMENT_LEN
        );
    }

    #[test]
    fn malformed_frames_never_panic() {
        assert!(parse_server_message("").is_none());
        assert!(parse_server_message("not json").is_none());
        assert!(parse_server_message("{}").is_none());
        let parsed = parse_server_message(r#"{"type":"version","minSchemaVersion":0}"#);
        assert!(
            parsed.is_none(),
            "a version frame without maxSchemaVersion is rejected, not defaulted"
        );
        assert_eq!(
            parse_server_message(r#"{"type":"something_new"}"#),
            Some(ServerMessage::Unsupported)
        );
    }

    #[test]
    fn value_address_round_trips_through_the_wire_format() {
        let command = ClientCommand::set_value(
            7,
            12,
            ZwaveValueId::new(CC_BINARY_SWITCH, 0, "targetValue"),
            json!(true),
        );
        let text = serde_json::to_string(&command).unwrap();
        assert!(text.contains(r#""command":"node.set_value""#));
        assert!(text.contains(r#""commandClass":37"#));
        assert!(text.contains(r#""property":"targetValue""#));
        let parsed: ClientCommand = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, command);
    }

    #[test]
    fn properties_accept_both_names_and_integers() {
        let named: ZwaveValue =
            serde_json::from_value(json!({"commandClass": 38, "property": "currentValue"}))
                .unwrap();
        assert_eq!(
            named.property,
            Some(ZwaveProperty::Name("currentValue".into()))
        );
        assert!(named.property_is("currentValue"));

        let numeric: ZwaveValue =
            serde_json::from_value(json!({"commandClass": 112, "property": 3})).unwrap();
        assert_eq!(numeric.property, Some(ZwaveProperty::Index(3)));
        assert_eq!(numeric.property_text().as_deref(), Some("3"));

        let float_integer: ZwaveValue =
            serde_json::from_value(json!({"commandClass": 112, "property": 4.0})).unwrap();
        assert_eq!(float_integer.property, Some(ZwaveProperty::Index(4)));
        assert!(
            serde_json::from_value::<ZwaveValue>(json!({"commandClass": 112, "property": 4.5}))
                .is_err(),
            "a fractional property is not a usable value address"
        );

        let id = ZwaveValueId::new(CC_CONFIGURATION, 0, 3i64);
        assert_eq!(
            serde_json::to_value(&id).unwrap(),
            json!({"commandClass": CC_CONFIGURATION, "endpoint": 0, "property": 3})
        );
    }

    #[test]
    fn value_payload_numeric_validation() {
        let value =
            ZwaveValue::new(CC_MULTILEVEL_SENSOR, 0, "Air temperature").with_value(json!(21.5));
        assert_eq!(value.as_f64(), Some(21.5));

        let non_finite =
            ZwaveValue::new(CC_MULTILEVEL_SENSOR, 0, "Air temperature").with_value(json!("hot"));
        assert_eq!(non_finite.as_f64(), None);
    }

    #[test]
    fn event_kinds_are_classified() {
        let event = ZwaveEvent {
            source: Some("node".to_string()),
            event: "value updated".to_string(),
            node_id: Some(4),
            args: Some(json!({"commandClass": 37, "property": "currentValue", "newValue": true})),
            fields: Map::new(),
        };
        assert!(event.is_node_source());
        assert_eq!(event.kind(), ZwaveEventKind::ValueUpdated);
        let args = event.parse_args().unwrap();
        assert_eq!(args.command_class, Some(CC_BINARY_SWITCH));
        assert_eq!(args.new_value, Some(json!(true)));

        let added = ZwaveEvent {
            event: "value added".to_string(),
            ..event
        };
        assert_eq!(added.kind(), ZwaveEventKind::ValueAdded);

        let dead = ZwaveEvent {
            source: Some("node".to_string()),
            event: "dead".to_string(),
            node_id: Some(4),
            args: None,
            fields: Map::new(),
        };
        assert_eq!(dead.kind(), ZwaveEventKind::Dead);
        assert!(dead.parse_args().is_none());

        let removed = ZwaveEvent {
            source: Some("controller".to_string()),
            event: "node removed".to_string(),
            node_id: None,
            args: Some(json!({ "nodeId": 9, "reason": 1 })),
            fields: Map::new(),
        };
        assert_eq!(removed.kind(), ZwaveEventKind::NodeRemoved);
        assert_eq!(removed.node_id_or_args(), Some(9));
    }

    #[test]
    fn integer_payloads_accept_whole_floats_only() {
        let node = |value: Value| ZwaveValue::new(CC_DOOR_LOCK, 0, "currentMode").with_value(value);
        assert_eq!(node(json!(255)).as_i64(), Some(255));
        assert_eq!(node(json!(255.0)).as_i64(), Some(255));
        assert_eq!(node(json!(254.5)).as_i64(), None);
        assert_eq!(node(json!("255")).as_i64(), None);
    }

    #[test]
    fn device_classes_accept_objects_and_bare_forms() {
        let object = ZwaveDeviceClass::from_value(&json!({
            "basic": { "key": 4, "label": "Routing Slave" },
            "generic": { "key": 17, "label": "Switch Multilevel" },
            "specific": { "key": 6, "label": "Motor Control Class B" }
        }));
        assert_eq!(object.generic_key(), Some(GENERIC_TYPE_SWITCH_MULTILEVEL));
        assert_eq!(object.specific_key(), Some(6));
        assert!(object.is_motor_or_barrier());

        let integer = ZwaveDeviceClass::from_value(&json!(GENERIC_TYPE_ENTRY_CONTROL));
        assert_eq!(integer.generic_key(), Some(GENERIC_TYPE_ENTRY_CONTROL));
        assert!(integer.is_motor_or_barrier(), "entry control is a barrier");

        let label = ZwaveDeviceClass::from_value(&json!("Garage Door"));
        assert_eq!(label.generic_key(), None);
        assert_eq!(
            label.generic.as_ref().and_then(|e| e.label.as_deref()),
            Some("Garage Door")
        );
        assert!(label.is_motor_or_barrier());

        let plain_dimmer = ZwaveDeviceClass::from_value(&json!({
            "generic": { "key": 17, "label": "Switch Multilevel" },
            "specific": { "key": 1, "label": "Power Switch Multilevel" }
        }));
        assert!(!plain_dimmer.is_motor_or_barrier());

        let text_number = ZwaveDeviceClass::from_value(&json!("64"));
        assert_eq!(text_number.generic_key(), Some(64));
    }

    #[test]
    fn hardware_fingerprints_only_conflict_when_both_are_identified() {
        let known = HardwareFingerprint {
            manufacturer_id: Some(0x0086),
            product_type: Some(0x0003),
            product_id: Some(0x0064),
            ..Default::default()
        };
        let same = known.clone();
        let other = HardwareFingerprint {
            product_id: Some(0x0065),
            ..known.clone()
        };
        let unknown = HardwareFingerprint::default();

        assert!(known.is_identified());
        assert!(!known.conflicts_with(&same));
        assert!(known.conflicts_with(&other));
        assert!(
            !known.conflicts_with(&unknown),
            "a partial snapshot that omits identity must not look like a swap"
        );
        assert!(!unknown.conflicts_with(&known));

        let different_firmware = HardwareFingerprint {
            firmware_version: Some("2.0".to_string()),
            ..known.clone()
        };
        assert!(
            !known.conflicts_with(&different_firmware),
            "a firmware upgrade is not a hardware swap"
        );
    }

    #[test]
    fn snapshots_skip_malformed_nodes_and_values_but_keep_the_rest() {
        let state = ZwaveState::from_json(json!({
            "nodes": [
                { "nodeId": 2, "status": 999, "values": [
                    { "commandClass": 37, "property": "currentValue", "value": true },
                    { "commandClass": 112, "property": 3, "value": 7 },
                    { "commandClass": 37, "property": { "bad": true }, "value": true }
                ]},
                { "nodeId": "not-a-node" },
                { "nodeId": 4, "status": "alive", "values": [] }
            ]
        }))
        .expect("a structurally valid snapshot parses");

        assert_eq!(state.nodes.len(), 2, "the malformed node is skipped");
        assert_eq!(state.nodes[0].node_id, 2);
        assert_eq!(state.nodes[0].status, Some(999));
        assert_eq!(
            state.nodes[0].values.len(),
            2,
            "the malformed value is skipped, the numeric one is kept"
        );
        assert_eq!(
            state.nodes[0].values[1].property,
            Some(ZwaveProperty::Index(3))
        );
        assert_eq!(
            state.nodes[1].status, None,
            "a non-numeric status is ignored"
        );
    }

    #[test]
    fn structurally_unusable_snapshots_are_errors() {
        for payload in [
            json!("not-a-state"),
            json!({ "nodes": "nope" }),
            json!({}),
            json!([1, 2, 3]),
        ] {
            assert!(
                ZwaveState::from_json(payload.clone()).is_err(),
                "payload {payload} must not look like a usable snapshot"
            );
        }
    }
}
