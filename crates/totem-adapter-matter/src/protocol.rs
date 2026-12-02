//! Clean-room wire protocol for the Matter Controller Sidecar JSON WebSocket API.
//!
//! The frames in this module follow the public Matter Server WebSocket surface used by
//! `matterjs-server` and the Python Matter Server: a `server_info` frame on connect,
//! `start_listening` / `device_command` / `write_attribute` commands carrying a
//! `message_id`, correlated `result` or `error_code` responses, and asynchronous
//! `attribute_updated` / node lifecycle events.
//!
//! Wire-format names required by the remote server are confined to `serde` attributes
//! here so the rest of the crate speaks Totem vocabulary (Adapter, Thing, Event, Path,
//! Schema, Route, Grant). Parsing is fully checked: malformed frames never panic.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Matter OnOff cluster (`0x0006`).
pub const CLUSTER_ON_OFF: u32 = 0x0006;
/// Matter LevelControl cluster (`0x0008`).
pub const CLUSTER_LEVEL_CONTROL: u32 = 0x0008;
/// Matter DoorLock cluster (`0x0101`).
pub const CLUSTER_DOOR_LOCK: u32 = 0x0101;
/// Matter Thermostat cluster (`0x0201`).
pub const CLUSTER_THERMOSTAT: u32 = 0x0201;
/// Matter ColorControl cluster (`0x0300`).
pub const CLUSTER_COLOR_CONTROL: u32 = 0x0300;
/// Matter TemperatureMeasurement cluster (`0x0402`).
pub const CLUSTER_TEMPERATURE_MEASUREMENT: u32 = 0x0402;
/// Matter OccupancySensing cluster (`0x0406`).
pub const CLUSTER_OCCUPANCY_SENSING: u32 = 0x0406;

/// OnOff `OnOff` attribute.
pub const ATTR_ON_OFF: u32 = 0;
/// LevelControl `CurrentLevel` attribute.
pub const ATTR_CURRENT_LEVEL: u32 = 0;
/// ColorControl `ColorTemperatureMireds` attribute.
pub const ATTR_COLOR_TEMPERATURE_MIREDS: u32 = 7;
/// DoorLock `LockState` attribute (`0` not fully locked, `1` locked, `2` unlocked).
pub const ATTR_LOCK_STATE: u32 = 0;
/// Thermostat `LocalTemperature` attribute.
pub const ATTR_LOCAL_TEMPERATURE: u32 = 0;
/// Thermostat `OccupiedCoolingSetpoint` attribute.
pub const ATTR_OCCUPIED_COOLING_SETPOINT: u32 = 17;
/// Thermostat `OccupiedHeatingSetpoint` attribute.
pub const ATTR_OCCUPIED_HEATING_SETPOINT: u32 = 18;
/// Thermostat `SystemMode` attribute.
pub const ATTR_SYSTEM_MODE: u32 = 28;
/// TemperatureMeasurement `MeasuredValue` attribute (i16, `0.01 °C`).
pub const ATTR_MEASURED_VALUE: u32 = 0;
/// OccupancySensing `Occupancy` attribute (bitmap, bit 0 = occupied).
pub const ATTR_OCCUPANCY: u32 = 0;

/// DoorLock state: not fully locked (for example a jammed bolt).
pub const LOCK_STATE_NOT_FULLY_LOCKED: u64 = 0;
/// DoorLock state: locked.
pub const LOCK_STATE_LOCKED: u64 = 1;
/// DoorLock state: unlocked.
pub const LOCK_STATE_UNLOCKED: u64 = 2;

/// Thermostat `SystemMode` value: off.
pub const SYSTEM_MODE_OFF: u64 = 0;
/// Thermostat `SystemMode` value: auto.
pub const SYSTEM_MODE_AUTO: u64 = 1;
/// Thermostat `SystemMode` value: cooling.
pub const SYSTEM_MODE_COOL: u64 = 3;
/// Thermostat `SystemMode` value: heating.
pub const SYSTEM_MODE_HEAT: u64 = 4;

/// Matter command name for turning an OnOff cluster on.
pub const COMMAND_ON: &str = "On";
/// Matter command name for turning an OnOff cluster off.
pub const COMMAND_OFF: &str = "Off";
/// Matter command name for moving a LevelControl cluster to a level.
pub const COMMAND_MOVE_TO_LEVEL_WITH_ON_OFF: &str = "MoveToLevelWithOnOff";
/// Matter command name for moving a ColorControl cluster to a mired value.
pub const COMMAND_MOVE_TO_COLOR_TEMPERATURE: &str = "MoveToColorTemperature";
/// Matter command name for locking a DoorLock cluster.
pub const COMMAND_LOCK_DOOR: &str = "LockDoor";
/// Matter command name for unlocking a DoorLock cluster.
pub const COMMAND_UNLOCK_DOOR: &str = "UnlockDoor";

/// Default cap on the number of attribute snapshots kept per Matter node.
pub const DEFAULT_MAX_ATTRIBUTES_PER_NODE: usize = 2048;

/// Returns `true` when `command_name` is a real command on `cluster_id`.
///
/// This is the exact per-cluster allowlist implemented by the Matter Data Model
/// specification clusters this Adapter projects. Anything else (for example the
/// non-existent `SetSystemMode` / `SetOccupiedHeatingSetpoint` "commands") is rejected:
/// Thermostat writes travel as `write_attribute`, never as `device_command`.
pub fn is_allowed_device_command(cluster_id: u32, command_name: &str) -> bool {
    match cluster_id {
        CLUSTER_ON_OFF => matches!(command_name, COMMAND_ON | COMMAND_OFF),
        CLUSTER_LEVEL_CONTROL => command_name == COMMAND_MOVE_TO_LEVEL_WITH_ON_OFF,
        CLUSTER_COLOR_CONTROL => command_name == COMMAND_MOVE_TO_COLOR_TEMPERATURE,
        CLUSTER_DOOR_LOCK => matches!(command_name, COMMAND_LOCK_DOOR | COMMAND_UNLOCK_DOOR),
        _ => false,
    }
}

/// Parsed `"<endpoint>/<cluster_id>/<attribute_id>"` attribute path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AttributePath {
    /// Endpoint identifier inside the Matter node.
    pub endpoint: u16,
    /// Matter cluster identifier.
    pub cluster_id: u32,
    /// Matter attribute identifier.
    pub attribute_id: u32,
}

impl AttributePath {
    /// Parses `"<endpoint>/<cluster_id>/<attribute_id>"`, returning `None` when malformed.
    ///
    /// Exactly three numeric components are required. Values that overflow `u16` / `u32`,
    /// empty components, and extra components are rejected without panicking.
    pub fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.split('/');
        let endpoint = parts.next()?.trim().parse::<u16>().ok()?;
        let cluster_id = parts.next()?.trim().parse::<u32>().ok()?;
        let attribute_id = parts.next()?.trim().parse::<u32>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            endpoint,
            cluster_id,
            attribute_id,
        })
    }
}

impl fmt::Display for AttributePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}/{}",
            self.endpoint, self.cluster_id, self.attribute_id
        )
    }
}

/// `server_info` frame sent by the Matter sidecar immediately after the WebSocket connects.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfoMessage {
    #[serde(default)]
    pub fabric_id: u64,
    #[serde(default)]
    pub compressed_fabric_id: u64,
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub min_supported_schema_version: u32,
    #[serde(default)]
    pub sdk_version: String,
    #[serde(default)]
    pub wifi_credentials_set: bool,
    #[serde(default)]
    pub thread_credentials_set: bool,
}

impl ServerInfoMessage {
    /// Parses a JSON object, accepting both a bare `server_info` frame and its `data` payload.
    pub fn from_value(value: &Value) -> Option<Self> {
        let obj = value.as_object()?;
        if !obj.contains_key("fabric_id") && !obj.contains_key("sdk_version") {
            return None;
        }
        Some(Self {
            fabric_id: json_u64(obj.get("fabric_id")).unwrap_or(0),
            compressed_fabric_id: json_u64(obj.get("compressed_fabric_id")).unwrap_or(0),
            schema_version: json_u32(obj.get("schema_version")).unwrap_or(0),
            min_supported_schema_version: json_u32(obj.get("min_supported_schema_version"))
                .unwrap_or(0),
            sdk_version: obj
                .get("sdk_version")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            wifi_credentials_set: obj
                .get("wifi_credentials_set")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            thread_credentials_set: obj
                .get("thread_credentials_set")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }
}

/// Snapshot of one Matter node returned by `start_listening`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatterNode {
    pub node_id: u64,
    #[serde(default = "default_available")]
    pub available: bool,
    #[serde(default)]
    pub attributes: BTreeMap<String, Value>,
}

fn default_available() -> bool {
    true
}

impl MatterNode {
    /// Creates an available node snapshot with no attributes.
    pub fn new(node_id: u64) -> Self {
        Self {
            node_id,
            available: true,
            attributes: BTreeMap::new(),
        }
    }

    /// Adds or replaces one attribute snapshot keyed by `"endpoint/cluster/attribute"`.
    pub fn with_attribute(mut self, path: impl Into<String>, value: Value) -> Self {
        self.attributes.insert(path.into(), value);
        self
    }

    /// Parses a node snapshot from a JSON object, tolerating a numeric string `node_id`
    /// and keeping at most [`DEFAULT_MAX_ATTRIBUTES_PER_NODE`] attributes.
    pub fn from_value(value: &Value) -> Option<Self> {
        Self::from_value_with_limit(value, DEFAULT_MAX_ATTRIBUTES_PER_NODE)
    }

    /// Parses a node snapshot keeping at most `max_attributes` attribute entries.
    ///
    /// The cap is enforced **before** any attribute value is cloned: malformed keys are
    /// skipped and iteration stops once the accepted-attribute budget is exhausted, so a
    /// hostile snapshot can neither blow up memory nor exceed the caller's budget.
    pub fn from_value_with_limit(value: &Value, max_attributes: usize) -> Option<Self> {
        let obj = value.as_object()?;
        let node_id = json_u64(obj.get("node_id"))?;
        let available = obj
            .get("available")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let mut attributes = BTreeMap::new();
        if let Some(map) = obj.get("attributes").and_then(Value::as_object) {
            for (key, value) in map {
                if attributes.len() >= max_attributes {
                    break;
                }
                if AttributePath::parse(key).is_none() {
                    continue;
                }
                attributes.insert(key.clone(), value.clone());
            }
        }

        Some(Self {
            node_id,
            available,
            attributes,
        })
    }
}

/// Arguments for an outbound `device_command` frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceCommandArgs {
    pub endpoint_id: u16,
    pub node_id: u64,
    pub cluster_id: u32,
    pub command_name: String,
    #[serde(default)]
    pub payload: Value,
    /// Matter "timed interaction" timeout for commands that require one (DoorLock lock/unlock).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timed_request_timeout_ms: Option<u32>,
}

/// Arguments for an outbound `write_attribute` frame.
///
/// This mirrors the real Matter Server / `matterjs-server` wire shape exactly:
/// `{ "node_id": <u64>, "attribute_path": "<endpoint>/<cluster>/<attribute>", "value": <json> }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WriteAttributeArgs {
    pub node_id: u64,
    pub attribute_path: String,
    #[serde(default)]
    pub value: Value,
}

impl WriteAttributeArgs {
    /// Builds a real-shape `write_attribute` argument set for one attribute path.
    pub fn new(
        node_id: u64,
        endpoint_id: u16,
        cluster_id: u32,
        attribute_id: u32,
        value: Value,
    ) -> Self {
        let path = AttributePath {
            endpoint: endpoint_id,
            cluster_id,
            attribute_id,
        };
        Self {
            node_id,
            attribute_path: path.to_string(),
            value,
        }
    }
}

/// Builds the `start_listening` frame that asks the sidecar for a full node snapshot.
pub fn start_listening_frame(message_id: &str) -> Value {
    json!({
        "message_id": message_id,
        "command": "start_listening",
    })
}

/// Builds a correlated `device_command` frame.
pub fn device_command_frame(message_id: &str, args: &DeviceCommandArgs) -> Value {
    json!({
        "message_id": message_id,
        "command": "device_command",
        "args": args,
    })
}

/// Builds a correlated `write_attribute` frame.
pub fn write_attribute_frame(message_id: &str, args: &WriteAttributeArgs) -> Value {
    json!({
        "message_id": message_id,
        "command": "write_attribute",
        "args": args,
    })
}

/// One inbound frame decoded from the Matter sidecar.
#[derive(Debug, Clone, PartialEq)]
pub enum IncomingFrame {
    /// Initial handshake frame describing the sidecar.
    ServerInfo(ServerInfoMessage),
    /// Correlated success response.
    Result { message_id: String, result: Value },
    /// Correlated error response.
    Error {
        message_id: Option<String>,
        error_code: String,
        details: String,
    },
    /// Asynchronous event push such as `attribute_updated` or `node_added`.
    Event { event: String, data: Value },
    /// A frame this Adapter does not project.
    Unknown,
}

/// Parses one text frame into [`IncomingFrame`], returning a JSON error only when the
/// frame is not valid JSON. Valid but unrecognised frames decode to [`IncomingFrame::Unknown`].
pub fn parse_incoming(raw: &str) -> Result<IncomingFrame, serde_json::Error> {
    let value: Value = serde_json::from_str(raw)?;
    Ok(incoming_from_value(value))
}

/// Classifies an already-parsed JSON value into an [`IncomingFrame`].
pub fn incoming_from_value(value: Value) -> IncomingFrame {
    let Some(obj) = value.as_object() else {
        return IncomingFrame::Unknown;
    };

    if let Some(event) = obj.get("event").and_then(Value::as_str) {
        let data = obj.get("data").cloned().unwrap_or(Value::Null);
        if event == "server_info" {
            if let Some(info) = ServerInfoMessage::from_value(&data) {
                return IncomingFrame::ServerInfo(info);
            }
        }
        return IncomingFrame::Event {
            event: event.to_string(),
            data,
        };
    }

    if obj.contains_key("message_id") {
        let message_id = obj.get("message_id").and_then(json_scalar_to_string);
        if obj.contains_key("error_code") {
            let error_code = obj
                .get("error_code")
                .and_then(json_scalar_to_string)
                .unwrap_or_else(|| "unknown".to_string());
            let details = obj
                .get("details")
                .and_then(json_scalar_to_string)
                .unwrap_or_default();
            return IncomingFrame::Error {
                message_id,
                error_code,
                details,
            };
        }
        if let Some(result) = obj.get("result") {
            if let Some(message_id) = message_id {
                return IncomingFrame::Result {
                    message_id,
                    result: result.clone(),
                };
            }
        }
    }

    if let Some(info) = ServerInfoMessage::from_value(&value) {
        return IncomingFrame::ServerInfo(info);
    }

    IncomingFrame::Unknown
}

/// Parses `attribute_updated` data in either `[node_id, path, value]` array form or
/// object form (`node_id`, `attribute_path`, `attribute_value`).
pub fn parse_attribute_update(data: &Value) -> Option<(u64, AttributePath, Value)> {
    if let Some(items) = data.as_array() {
        if items.len() < 3 {
            return None;
        }
        let node_id = json_u64(items.first())?;
        let path = AttributePath::parse(items.get(1)?.as_str()?)?;
        return Some((node_id, path, items.get(2)?.clone()));
    }

    let obj = data.as_object()?;
    let node_id = json_u64(obj.get("node_id"))?;
    let raw_path = obj
        .get("attribute_path")
        .or_else(|| obj.get("path"))
        .and_then(Value::as_str)?;
    let path = AttributePath::parse(raw_path)?;
    let value = obj
        .get("attribute_value")
        .or_else(|| obj.get("value"))
        .cloned()?;
    Some((node_id, path, value))
}

/// Extracts node snapshots from `node_added` / `node_updated` event data.
pub fn extract_nodes(data: &Value) -> Vec<MatterNode> {
    extract_nodes_with_limit(data, DEFAULT_MAX_ATTRIBUTES_PER_NODE)
}

/// Extracts node snapshots from `node_added` / `node_updated` event data, keeping at most
/// `max_attributes` attributes per node.
pub fn extract_nodes_with_limit(data: &Value, max_attributes: usize) -> Vec<MatterNode> {
    if let Some(items) = data.as_array() {
        return items
            .iter()
            .filter_map(|item| MatterNode::from_value_with_limit(item, max_attributes))
            .collect();
    }
    MatterNode::from_value_with_limit(data, max_attributes)
        .into_iter()
        .collect()
}

/// Extracts a node identifier from `node_removed` event data.
pub fn extract_node_id(data: &Value) -> Option<u64> {
    if let Some(items) = data.as_array() {
        return items.first().and_then(|value| json_u64(Some(value)));
    }
    if let Some(obj) = data.as_object() {
        return json_u64(obj.get("node_id"));
    }
    json_u64(Some(data))
}

/// Converts a JSON scalar into its string form (used for numeric or string message IDs).
pub fn json_scalar_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

/// Reads a `u64` from a JSON number or numeric string.
pub fn json_u64(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::Number(number) => number
            .as_u64()
            .or_else(|| number.as_i64().and_then(|n| u64::try_from(n).ok())),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// Reads a `u32` from a JSON number or numeric string.
pub fn json_u32(value: Option<&Value>) -> Option<u32> {
    json_u64(value).and_then(|n| u32::try_from(n).ok())
}

/// Returns `true` for clusters this Adapter projects into Totem Things.
pub fn is_supported_cluster(cluster_id: u32) -> bool {
    matches!(
        cluster_id,
        CLUSTER_ON_OFF
            | CLUSTER_LEVEL_CONTROL
            | CLUSTER_DOOR_LOCK
            | CLUSTER_THERMOSTAT
            | CLUSTER_COLOR_CONTROL
            | CLUSTER_TEMPERATURE_MEASUREMENT
            | CLUSTER_OCCUPANCY_SENSING
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribute_path_accepts_only_three_numeric_components() {
        let parsed = AttributePath::parse("1/257/0").unwrap();
        assert_eq!(parsed.endpoint, 1);
        assert_eq!(parsed.cluster_id, 257);
        assert_eq!(parsed.attribute_id, 0);

        for malformed in [
            "",
            "1/6",
            "1/6/0/9",
            "x/6/0",
            "1/999999999999/0",
            "1/-1/0",
            "65536/6/0",
        ] {
            assert!(
                AttributePath::parse(malformed).is_none(),
                "expected '{malformed}' to be rejected"
            );
        }
    }

    #[test]
    fn server_info_accepts_bare_and_event_frames() {
        let bare = json!({
            "fabric_id": 7,
            "compressed_fabric_id": 7,
            "schema_version": 11,
            "min_supported_schema_version": 11,
            "sdk_version": "test",
            "wifi_credentials_set": false,
            "thread_credentials_set": true
        });
        assert!(matches!(
            incoming_from_value(bare),
            IncomingFrame::ServerInfo(info) if info.fabric_id == 7 && info.thread_credentials_set
        ));

        let event = json!({ "event": "server_info", "data": { "sdk_version": "test" } });
        assert!(matches!(
            incoming_from_value(event),
            IncomingFrame::ServerInfo(info) if info.sdk_version == "test"
        ));
    }

    #[test]
    fn incoming_frames_never_panic_on_odd_shapes() {
        for raw in [
            "null",
            "[]",
            "{\"message_id\":{}}",
            "{\"message_id\":1,\"error_code\":{\"nested\":true}}",
            "{\"event\":\"attribute_updated\",\"data\":[1,\"bad\",true]}",
        ] {
            let frame = parse_incoming(raw).expect("valid JSON");
            assert!(!matches!(frame, IncomingFrame::Result { .. }));
        }
        assert!(parse_incoming("not json").is_err());
    }

    #[test]
    fn attribute_update_accepts_array_and_object_forms() {
        let (node, path, value) =
            parse_attribute_update(&json!([3, "1/768/7", 250])).expect("array form");
        assert_eq!(node, 3);
        assert_eq!(path.cluster_id, CLUSTER_COLOR_CONTROL);
        assert_eq!(value, json!(250));

        let (node, path, value) = parse_attribute_update(&json!({
            "node_id": "4",
            "attribute_path": "2/257/0",
            "attribute_value": 1
        }))
        .expect("object form");
        assert_eq!(node, 4);
        assert_eq!(path.endpoint, 2);
        assert_eq!(path.cluster_id, CLUSTER_DOOR_LOCK);
        assert_eq!(value, json!(1));
    }

    #[test]
    fn node_snapshot_caps_attributes_before_cloning_values() {
        let mut attributes = serde_json::Map::new();
        for index in 0..50u32 {
            attributes.insert(format!("1/{index}/0"), json!("payload"));
        }
        let raw = json!({ "node_id": 9, "available": true, "attributes": attributes });

        let capped = MatterNode::from_value_with_limit(&raw, 4).expect("node parses");
        assert_eq!(capped.attributes.len(), 4);

        let default_cap = MatterNode::from_value(&raw).expect("node parses");
        assert_eq!(default_cap.attributes.len(), 50);

        // Malformed keys never consume the budget.
        let raw = json!({
            "node_id": 9,
            "attributes": {
                "not-an-attribute-path": 1,
                "1/6/0": true,
                "1/8/0": 254,
            }
        });
        let node = MatterNode::from_value_with_limit(&raw, 1).expect("node parses");
        assert_eq!(node.attributes.len(), 1);
    }

    #[test]
    fn write_attribute_frame_matches_real_matter_server_shape() {
        let args = WriteAttributeArgs::new(7, 3, CLUSTER_THERMOSTAT, ATTR_SYSTEM_MODE, json!(4));
        assert_eq!(args.node_id, 7);
        assert_eq!(args.attribute_path, "3/513/28");
        let frame = write_attribute_frame("msg-1", &args);
        assert_eq!(
            frame,
            json!({
                "message_id": "msg-1",
                "command": "write_attribute",
                "args": { "node_id": 7, "attribute_path": "3/513/28", "value": 4 },
            })
        );
        assert!(frame["args"].get("endpoint_id").is_none());
        assert!(frame["args"].get("cluster_id").is_none());
    }

    #[test]
    fn device_command_allowlist_rejects_invented_thermostat_commands() {
        assert!(is_allowed_device_command(CLUSTER_ON_OFF, COMMAND_ON));
        assert!(is_allowed_device_command(CLUSTER_ON_OFF, COMMAND_OFF));
        assert!(!is_allowed_device_command(CLUSTER_ON_OFF, "Toggle"));
        assert!(is_allowed_device_command(
            CLUSTER_LEVEL_CONTROL,
            COMMAND_MOVE_TO_LEVEL_WITH_ON_OFF
        ));
        assert!(is_allowed_device_command(
            CLUSTER_COLOR_CONTROL,
            COMMAND_MOVE_TO_COLOR_TEMPERATURE
        ));
        assert!(is_allowed_device_command(
            CLUSTER_DOOR_LOCK,
            COMMAND_LOCK_DOOR
        ));
        assert!(is_allowed_device_command(
            CLUSTER_DOOR_LOCK,
            COMMAND_UNLOCK_DOOR
        ));
        // The Thermostat cluster has no such commands: it is driven by write_attribute.
        assert!(!is_allowed_device_command(
            CLUSTER_THERMOSTAT,
            "SetSystemMode"
        ));
        assert!(!is_allowed_device_command(
            CLUSTER_THERMOSTAT,
            "SetOccupiedHeatingSetpoint"
        ));
        assert!(!is_allowed_device_command(CLUSTER_DOOR_LOCK, COMMAND_ON));
    }

    #[test]
    fn timed_request_timeout_is_omitted_when_absent() {
        let args = DeviceCommandArgs {
            endpoint_id: 1,
            node_id: 1,
            cluster_id: CLUSTER_ON_OFF,
            command_name: COMMAND_ON.to_string(),
            payload: json!({}),
            timed_request_timeout_ms: None,
        };
        let frame = device_command_frame("msg-2", &args);
        assert!(frame["args"].get("timed_request_timeout_ms").is_none());

        let args = DeviceCommandArgs {
            timed_request_timeout_ms: Some(1000),
            ..args
        };
        let frame = device_command_frame("msg-3", &args);
        assert_eq!(frame["args"]["timed_request_timeout_ms"], 1000);
    }
}
