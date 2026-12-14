//! Clean-room Home Assistant MQTT Discovery topic & configuration parser.
//!
//! Parses `<discovery_prefix>/<component>/[<node_id>/]<object_id>/config` topics (component
//! discovery) and `<discovery_prefix>/device/[<node_id>/]<object_id>/config` topics (device
//! discovery, one payload with a `cmps` map of components), expands HA's abbreviated keys and
//! `~` base-topic shorthand, extracts device and origin metadata, availability topics, and
//! every component topic.
//!
//! Reference: Home Assistant MQTT Discovery specification
//! <https://www.home-assistant.io/integrations/mqtt/#mqtt-discovery>

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use wrath_adapter_sdk::wrath_core::Path;

/// Largest discovery payload read, in bytes. A bigger one is ignored.
pub const MAX_DISCOVERY_PAYLOAD_BYTES: usize = 64 * 1024;

/// Most components one device-discovery payload may carry.
pub const MAX_DEVICE_COMPONENTS: usize = 64;

/// Supported Home Assistant MQTT Discovery component types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryComponent {
    Light,
    Switch,
    Sensor,
    BinarySensor,
    Cover,
    Lock,
    Climate,
    Button,
    Fan,
    Valve,
    AlarmControlPanel,
    Number,
    Select,
    Scene,
    Humidifier,
}

impl DiscoveryComponent {
    /// Every component this parser understands.
    pub const ALL: [Self; 15] = [
        Self::Light,
        Self::Switch,
        Self::Sensor,
        Self::BinarySensor,
        Self::Cover,
        Self::Lock,
        Self::Climate,
        Self::Button,
        Self::Fan,
        Self::Valve,
        Self::AlarmControlPanel,
        Self::Number,
        Self::Select,
        Self::Scene,
        Self::Humidifier,
    ];

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == raw)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Switch => "switch",
            Self::Sensor => "sensor",
            Self::BinarySensor => "binary_sensor",
            Self::Cover => "cover",
            Self::Lock => "lock",
            Self::Climate => "climate",
            Self::Button => "button",
            Self::Fan => "fan",
            Self::Valve => "valve",
            Self::AlarmControlPanel => "alarm_control_panel",
            Self::Number => "number",
            Self::Select => "select",
            Self::Scene => "scene",
            Self::Humidifier => "humidifier",
        }
    }

    /// Whether a change to this component opens a door, a gate, a valve or the alarm, so the
    /// hub treats its trait as `SafetyClass::Critical`.
    pub fn is_critical(&self) -> bool {
        matches!(
            self,
            Self::Lock | Self::Cover | Self::Valve | Self::AlarmControlPanel
        )
    }
}

/// Parsed Home Assistant MQTT Discovery topic, or one entity of a multi-entity discovery
/// message (device-based discovery, Tasmota's own discovery).
///
/// Grammar: `<discovery_prefix>/<component>/[<node_id>/]<object_id>/config`
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DiscoveryTopic {
    pub prefix: String,
    pub component: DiscoveryComponent,
    pub node_id: Option<String>,
    pub object_id: String,
    /// The multi-entity discovery message this entity came from, when it did not have a topic
    /// of its own (`homeassistant/device/plug/config`, `tasmota/discovery/<mac>/config`).
    pub group: Option<String>,
}

impl DiscoveryTopic {
    /// Parses a topic string against `expected_prefix` (typically `"homeassistant"`).
    pub fn parse(topic: &str, expected_prefix: &str) -> Option<Self> {
        let prefix = expected_prefix.trim_matches('/');
        let rest = topic.strip_prefix(prefix)?.strip_prefix('/')?;
        let segments: Vec<&str> = rest.split('/').collect();
        if segments.last() != Some(&"config") {
            return None;
        }
        match segments.as_slice() {
            [comp, object_id, "config"] if !object_id.is_empty() => Some(Self {
                prefix: prefix.to_string(),
                component: DiscoveryComponent::parse(comp)?,
                node_id: None,
                object_id: (*object_id).to_string(),
                group: None,
            }),
            [comp, node_id, object_id, "config"]
                if !node_id.is_empty() && !object_id.is_empty() =>
            {
                Some(Self {
                    prefix: prefix.to_string(),
                    component: DiscoveryComponent::parse(comp)?,
                    node_id: Some((*node_id).to_string()),
                    object_id: (*object_id).to_string(),
                    group: None,
                })
            }
            _ => None,
        }
    }

    /// One entity of the multi-entity discovery message `group`.
    pub fn grouped(
        prefix: impl Into<String>,
        group: impl Into<String>,
        component: DiscoveryComponent,
        node_id: Option<String>,
        object_id: impl Into<String>,
    ) -> Self {
        Self {
            prefix: prefix.into(),
            component,
            node_id,
            object_id: object_id.into(),
            group: Some(group.into()),
        }
    }

    /// Canonical key identifying this discovery topic slot.
    pub fn topic_key(&self) -> String {
        if let Some(group) = &self.group {
            return format!("{group}#{}/{}", self.component.as_str(), self.object_id);
        }
        match &self.node_id {
            Some(node) => format!(
                "{}/{}/{}/{}",
                self.prefix,
                self.component.as_str(),
                node,
                self.object_id
            ),
            None => format!("{}/{}/{}", self.prefix, self.component.as_str(), self.object_id),
        }
    }
}

/// A device-based discovery topic: `<prefix>/device/[<node_id>/]<object_id>/config`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceDiscoveryTopic {
    pub prefix: String,
    pub node_id: Option<String>,
    pub object_id: String,
}

impl DeviceDiscoveryTopic {
    /// Parses a device-discovery topic against `expected_prefix`.
    pub fn parse(topic: &str, expected_prefix: &str) -> Option<Self> {
        let prefix = expected_prefix.trim_matches('/');
        let rest = topic.strip_prefix(prefix)?.strip_prefix('/')?;
        let segments: Vec<&str> = rest.split('/').collect();
        match segments.as_slice() {
            ["device", object_id, "config"] if !object_id.is_empty() => Some(Self {
                prefix: prefix.to_string(),
                node_id: None,
                object_id: (*object_id).to_string(),
            }),
            ["device", node_id, object_id, "config"]
                if !node_id.is_empty() && !object_id.is_empty() =>
            {
                Some(Self {
                    prefix: prefix.to_string(),
                    node_id: Some((*node_id).to_string()),
                    object_id: (*object_id).to_string(),
                })
            }
            _ => None,
        }
    }

    /// The key every component of this device is grouped under.
    pub fn group_key(&self) -> String {
        match &self.node_id {
            Some(node) => format!("{}/device/{node}/{}", self.prefix, self.object_id),
            None => format!("{}/device/{}", self.prefix, self.object_id),
        }
    }
}

/// One component of a device-discovery payload.
#[derive(Debug, Clone, PartialEq)]
pub enum DeviceComponentEntry {
    /// A component to mount or update.
    Config(Box<(DiscoveryTopic, DiscoveryConfig)>),
    /// A component sent with only its platform: remove it.
    Removed(DiscoveryTopic),
    /// A component that could not be read, with the reason.
    Invalid { key: String, reason: String },
}

/// Strategy combining multiple MQTT availability topics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvailabilityMode {
    All,
    Any,
    #[default]
    Latest,
}

/// One availability topic entry declared by a discovery payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailabilityTopicConfig {
    pub topic: String,
    pub payload_available: String,
    pub payload_not_available: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_template: Option<String>,
}

/// Normalized hardware/bridge metadata from HA MQTT Discovery's `device` block.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeviceMetadata {
    #[serde(default)]
    pub identifiers: Vec<String>,
    #[serde(default)]
    pub connections: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sw_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hw_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_device: Option<String>,
}

/// The software that announced a discovery payload (HA's `origin` / `o` block).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OriginMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sw_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_url: Option<String>,
}

/// Errors produced when parsing a discovery JSON payload.
#[derive(Debug, Error)]
pub enum DiscoveryParseError {
    #[error("invalid JSON in discovery payload: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("discovery payload must be a JSON object")]
    NotAnObject,
    #[error("invalid MQTT topic '{topic}' in discovery field '{field}': {reason}")]
    InvalidTopic {
        field: String,
        topic: String,
        reason: String,
    },
    #[error("discovery payload of {0} bytes is larger than the {MAX_DISCOVERY_PAYLOAD_BYTES} byte limit")]
    TooLarge(usize),
    #[error("device discovery payload is missing its components ('cmps')")]
    MissingComponents,
    #[error("device discovery payload has {0} components, more than the {MAX_DEVICE_COMPONENTS} limit")]
    TooManyComponents(usize),
}

/// Fully expanded Home Assistant MQTT Discovery configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    pub component: DiscoveryComponent,
    pub unique_id: String,
    pub name: Option<String>,
    pub object_id: String,
    pub device_class: Option<String>,
    pub unit_of_measurement: Option<String>,
    pub light_schema: String,
    pub state_topic: Option<String>,
    pub command_topic: Option<String>,
    pub value_template: Option<String>,
    // Light topics & scaling
    pub brightness_state_topic: Option<String>,
    pub brightness_command_topic: Option<String>,
    pub brightness_value_template: Option<String>,
    pub brightness_scale: u16,
    pub rgb_state_topic: Option<String>,
    pub rgb_command_topic: Option<String>,
    pub color_temp_state_topic: Option<String>,
    pub color_temp_command_topic: Option<String>,
    // Cover topics
    pub position_topic: Option<String>,
    pub set_position_topic: Option<String>,
    // Climate topics
    pub current_temperature_topic: Option<String>,
    pub current_temperature_template: Option<String>,
    pub temperature_state_topic: Option<String>,
    pub temperature_command_topic: Option<String>,
    pub mode_state_topic: Option<String>,
    pub mode_command_topic: Option<String>,
    // Fan topics
    pub percentage_state_topic: Option<String>,
    pub percentage_command_topic: Option<String>,
    pub percentage_value_template: Option<String>,
    // Payloads
    pub payload_on: String,
    pub payload_off: String,
    pub state_on: Option<String>,
    pub state_off: Option<String>,
    pub payload_open: String,
    pub payload_close: String,
    pub payload_stop: String,
    pub state_open: String,
    pub state_closed: String,
    pub payload_lock: String,
    pub payload_unlock: String,
    pub state_locked: String,
    pub state_unlocked: String,
    pub payload_press: String,
    // Availability & transport
    pub availability: Vec<AvailabilityTopicConfig>,
    pub availability_mode: AvailabilityMode,
    pub qos: u8,
    pub retain: bool,
    // Hardware grouping metadata
    pub device: Option<DeviceMetadata>,
    pub extra_metadata: BTreeMap<String, Value>,
    /// The software that announced this payload, when it said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<OriginMetadata>,
    /// `Some(true)` when the payload asks for optimistic mode, `Some(false)` when it refuses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optimistic: Option<bool>,
    /// Every `*_topic` option, expanded and validated, by its full option name.
    #[serde(default)]
    pub topics: BTreeMap<String, String>,
    /// Every other scalar or list option, by its full option name.
    #[serde(default)]
    pub options: BTreeMap<String, Value>,
}

/// Options whose value is a topic this adapter reads state from.
const STATE_TOPIC_KEYS: &[&str] = &[
    "state_topic",
    "brightness_state_topic",
    "rgb_state_topic",
    "rgbw_state_topic",
    "rgbww_state_topic",
    "hs_state_topic",
    "xy_state_topic",
    "color_temp_state_topic",
    "color_mode_state_topic",
    "position_topic",
    "tilt_status_topic",
    "current_temperature_topic",
    "temperature_state_topic",
    "mode_state_topic",
    "action_topic",
    "percentage_state_topic",
    "target_humidity_state_topic",
    "current_humidity_topic",
];

/// Top-level keys that never become plain options.
const STRUCTURED_KEYS: &[&str] = &[
    "availability",
    "device",
    "origin",
    "components",
    "platform",
    "~",
];

impl DiscoveryConfig {
    /// Parses a discovery JSON payload, expanding abbreviations and `~` base topics.
    pub fn parse_json(topic: &DiscoveryTopic, payload: &[u8]) -> Result<Self, DiscoveryParseError> {
        if payload.len() > MAX_DISCOVERY_PAYLOAD_BYTES {
            return Err(DiscoveryParseError::TooLarge(payload.len()));
        }
        let raw_value: Value = serde_json::from_slice(payload)?;
        Self::from_value(topic, &raw_value)
    }

    /// Parses an already-decoded discovery payload (abbreviated or not).
    pub fn from_value(topic: &DiscoveryTopic, raw: &Value) -> Result<Self, DiscoveryParseError> {
        let raw_obj = raw.as_object().ok_or(DiscoveryParseError::NotAnObject)?;
        Self::from_expanded(topic, &expand_top_level(raw_obj))
    }

    fn from_expanded(
        topic: &DiscoveryTopic,
        expanded: &Map<String, Value>,
    ) -> Result<Self, DiscoveryParseError> {
        let base_topic = expanded.get("~").and_then(Value::as_str);

        let get_str = |key: &str| -> Option<String> {
            expanded.get(key).and_then(Value::as_str).map(String::from)
        };
        let get_topic = |key: &str| -> Option<String> {
            get_str(key).map(|t| expand_base_topic(&t, base_topic))
        };

        let unique_id = get_str("unique_id").unwrap_or_else(|| match &topic.node_id {
            Some(node) => format!("{}:{}:{}", topic.component.as_str(), node, topic.object_id),
            None => format!("{}:{}", topic.component.as_str(), topic.object_id),
        });

        let payload_available_default =
            get_str("payload_available").unwrap_or_else(|| "online".to_string());
        let payload_not_available_default =
            get_str("payload_not_available").unwrap_or_else(|| "offline".to_string());

        let mut availability = Vec::new();
        if let Some(avty_topic) = get_topic("availability_topic") {
            availability.push(AvailabilityTopicConfig {
                topic: avty_topic,
                payload_available: payload_available_default.clone(),
                payload_not_available: payload_not_available_default.clone(),
                value_template: get_str("availability_template"),
            });
        }
        if let Some(avty_val) = expanded.get("availability") {
            let entries: Vec<&Map<String, Value>> = match avty_val {
                Value::Array(arr) => arr.iter().filter_map(Value::as_object).collect(),
                Value::Object(obj) => vec![obj],
                _ => Vec::new(),
            };
            for entry in entries {
                let entry_exp = expand_availability_entry(entry);
                if let Some(t) = entry_exp.get("topic").and_then(Value::as_str) {
                    availability.push(AvailabilityTopicConfig {
                        topic: expand_base_topic(t, base_topic),
                        payload_available: entry_exp
                            .get("payload_available")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| payload_available_default.clone()),
                        payload_not_available: entry_exp
                            .get("payload_not_available")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| payload_not_available_default.clone()),
                        value_template: entry_exp
                            .get("value_template")
                            .and_then(Value::as_str)
                            .map(String::from),
                    });
                }
            }
        }

        let availability_mode = match get_str("availability_mode").as_deref() {
            Some("all") => AvailabilityMode::All,
            Some("any") => AvailabilityMode::Any,
            _ => AvailabilityMode::Latest,
        };

        let device = expanded
            .get("device")
            .and_then(Value::as_object)
            .map(parse_device_metadata);
        let origin = expanded
            .get("origin")
            .and_then(Value::as_object)
            .map(parse_origin_metadata);

        let brightness_scale = expanded
            .get("brightness_scale")
            .and_then(Value::as_u64)
            .map(|v| v.clamp(1, u16::MAX as u64) as u16)
            .unwrap_or(255);

        let qos = expanded
            .get("qos")
            .and_then(Value::as_u64)
            .map(|v| v.min(2) as u8)
            .unwrap_or(0);

        let retain = expanded
            .get("retain")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut extra_metadata = BTreeMap::new();
        for key in ["state_class", "entity_category", "icon", "color_mode"] {
            if let Some(v) = expanded.get(key) {
                extra_metadata.insert(key.to_string(), v.clone());
            }
        }

        let mut topics = BTreeMap::new();
        let mut options = BTreeMap::new();
        for (key, value) in expanded {
            if STRUCTURED_KEYS.contains(&key.as_str()) {
                continue;
            }
            if key.ends_with("_topic") {
                if let Some(t) = value.as_str() {
                    topics.insert(key.clone(), expand_base_topic(t, base_topic));
                }
                continue;
            }
            if matches!(value, Value::Object(_)) {
                continue;
            }
            options.insert(key.clone(), value.clone());
        }
        // `availability_topic` lives in `availability`; it is no per-Thing state topic.
        topics.remove("availability_topic");

        let light_schema = get_str("schema").unwrap_or_else(|| "basic".to_string());
        let defaults = component_defaults(topic.component);
        let config = Self {
            component: topic.component,
            unique_id,
            name: get_str("name"),
            object_id: get_str("object_id").unwrap_or_else(|| topic.object_id.clone()),
            device_class: get_str("device_class"),
            unit_of_measurement: get_str("unit_of_measurement"),
            light_schema,
            state_topic: get_topic("state_topic"),
            command_topic: get_topic("command_topic"),
            value_template: get_str("value_template"),
            brightness_state_topic: get_topic("brightness_state_topic"),
            brightness_command_topic: get_topic("brightness_command_topic"),
            brightness_value_template: get_str("brightness_value_template"),
            brightness_scale,
            rgb_state_topic: get_topic("rgb_state_topic"),
            rgb_command_topic: get_topic("rgb_command_topic"),
            color_temp_state_topic: get_topic("color_temp_state_topic"),
            color_temp_command_topic: get_topic("color_temp_command_topic"),
            position_topic: get_topic("position_topic"),
            set_position_topic: get_topic("set_position_topic"),
            current_temperature_topic: get_topic("current_temperature_topic"),
            current_temperature_template: get_str("current_temperature_template"),
            temperature_state_topic: get_topic("temperature_state_topic"),
            temperature_command_topic: get_topic("temperature_command_topic"),
            mode_state_topic: get_topic("mode_state_topic"),
            mode_command_topic: get_topic("mode_command_topic"),
            percentage_state_topic: get_topic("percentage_state_topic"),
            percentage_command_topic: get_topic("percentage_command_topic"),
            percentage_value_template: get_str("percentage_value_template"),
            payload_on: get_str("payload_on").unwrap_or_else(|| "ON".to_string()),
            payload_off: get_str("payload_off").unwrap_or_else(|| "OFF".to_string()),
            state_on: get_str("state_on"),
            state_off: get_str("state_off"),
            payload_open: get_str("payload_open").unwrap_or_else(|| "OPEN".to_string()),
            payload_close: get_str("payload_close").unwrap_or_else(|| "CLOSE".to_string()),
            payload_stop: get_str("payload_stop").unwrap_or_else(|| "STOP".to_string()),
            state_open: get_str("state_open").unwrap_or_else(|| defaults.state_open.to_string()),
            state_closed: get_str("state_closed")
                .unwrap_or_else(|| defaults.state_closed.to_string()),
            payload_lock: get_str("payload_lock").unwrap_or_else(|| "LOCK".to_string()),
            payload_unlock: get_str("payload_unlock").unwrap_or_else(|| "UNLOCK".to_string()),
            state_locked: get_str("state_locked").unwrap_or_else(|| "LOCKED".to_string()),
            state_unlocked: get_str("state_unlocked").unwrap_or_else(|| "UNLOCKED".to_string()),
            payload_press: get_str("payload_press").unwrap_or_else(|| "PRESS".to_string()),
            availability,
            availability_mode,
            qos,
            retain,
            device,
            extra_metadata,
            origin,
            optimistic: expanded.get("optimistic").and_then(Value::as_bool),
            topics,
            options,
        };
        config.validate_topics()?;
        Ok(config)
    }

    /// Rejects empty topics or MQTT wildcards (`#` / `+`) in per-Thing topics so a hostile
    /// discovery payload cannot subscribe to `#` and eavesdrop or amplify broker traffic.
    pub fn validate_topics(&self) -> Result<(), DiscoveryParseError> {
        let named_topics: [(&str, Option<&str>); 17] = [
            ("state_topic", self.state_topic.as_deref()),
            ("command_topic", self.command_topic.as_deref()),
            ("brightness_state_topic", self.brightness_state_topic.as_deref()),
            ("brightness_command_topic", self.brightness_command_topic.as_deref()),
            ("rgb_state_topic", self.rgb_state_topic.as_deref()),
            ("rgb_command_topic", self.rgb_command_topic.as_deref()),
            ("color_temp_state_topic", self.color_temp_state_topic.as_deref()),
            ("color_temp_command_topic", self.color_temp_command_topic.as_deref()),
            ("position_topic", self.position_topic.as_deref()),
            ("set_position_topic", self.set_position_topic.as_deref()),
            ("current_temperature_topic", self.current_temperature_topic.as_deref()),
            ("temperature_state_topic", self.temperature_state_topic.as_deref()),
            ("temperature_command_topic", self.temperature_command_topic.as_deref()),
            ("mode_state_topic", self.mode_state_topic.as_deref()),
            ("mode_command_topic", self.mode_command_topic.as_deref()),
            ("percentage_state_topic", self.percentage_state_topic.as_deref()),
            ("percentage_command_topic", self.percentage_command_topic.as_deref()),
        ];

        for (field, maybe_topic) in named_topics {
            if let Some(t) = maybe_topic {
                validate_concrete_mqtt_topic(field, t)?;
            }
        }
        for (field, t) in &self.topics {
            validate_concrete_mqtt_topic(field, t)?;
        }
        for avty in &self.availability {
            validate_concrete_mqtt_topic("availability.topic", &avty.topic)?;
        }
        Ok(())
    }

    /// The topic for option `key` (`hs_command_topic`), expanded and validated.
    pub fn topic(&self, key: &str) -> Option<&str> {
        self.topics.get(key).map(String::as_str)
    }

    /// The string option `key` (`payload_arm_away`).
    pub fn option_str(&self, key: &str) -> Option<&str> {
        self.options.get(key).and_then(Value::as_str)
    }

    /// The numeric option `key` (`min`, `speed_range_max`).
    pub fn option_f64(&self, key: &str) -> Option<f64> {
        self.options
            .get(key)
            .and_then(|v| v.as_f64().or_else(|| v.as_str()?.trim().parse().ok()))
            .filter(|v| v.is_finite())
    }

    /// The boolean option `key` (`brightness`, `color_temp_kelvin`).
    pub fn option_bool(&self, key: &str) -> Option<bool> {
        self.options.get(key).and_then(Value::as_bool)
    }

    /// The list-of-strings option `key` (`options`, `supported_color_modes`).
    pub fn option_strings(&self, key: &str) -> Vec<String> {
        match self.options.get(key) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Whether this payload was announced by Zigbee2MQTT (its `origin`, its device
    /// identifiers, its bridge or its unique id say so).
    pub fn is_from_zigbee2mqtt(&self) -> bool {
        let origin_says = self
            .origin
            .as_ref()
            .and_then(|o| o.name.as_deref())
            .is_some_and(|n| n.trim().eq_ignore_ascii_case("zigbee2mqtt"));
        let device_says = self.device.as_ref().is_some_and(|d| {
            d.identifiers
                .iter()
                .any(|i| i.to_ascii_lowercase().starts_with("zigbee2mqtt_"))
                || d.via_device
                    .as_deref()
                    .is_some_and(|v| v.to_ascii_lowercase().starts_with("zigbee2mqtt_bridge"))
        });
        origin_says
            || device_says
            || self.unique_id.to_ascii_lowercase().ends_with("_zigbee2mqtt")
    }

    /// Derives a valid nested Wrath [`Path`] under `owned_prefix`.
    ///
    /// Devices with metadata nest cleanly as `<owned_prefix>/<device_slug>/<object_slug>`,
    /// grouping multi-component devices (e.g. a Zigbee bulb with light + linkquality sensor)
    /// under a common subtree.
    pub fn derive_thing_path(&self, owned_prefix: &Path, topic: &DiscoveryTopic) -> Path {
        let parent_slug = self
            .device
            .as_ref()
            .and_then(|d| d.identifiers.first().or(d.name.as_ref()))
            .or(topic.node_id.as_ref())
            .map(|s| sanitize_segment(s));

        let object_slug = sanitize_segment(&self.object_id);
        let base = owned_prefix.as_str().trim_end_matches('/');

        let raw = match parent_slug {
            Some(parent) if parent != object_slug => format!("{base}/{parent}/{object_slug}"),
            _ => format!("{base}/{}/{object_slug}", self.component.as_str()),
        };

        Path::new(&raw).unwrap_or_else(|_| {
            Path::new(format!("{base}/thing-{}", sanitize_segment(&self.unique_id)))
                .expect("sanitized fallback path is always valid")
        })
    }

    /// Returns all MQTT topics this discovered Thing needs subscribed to receive state
    /// and availability updates.
    pub fn subscribed_topics(&self) -> Vec<String> {
        let mut topics: Vec<String> = Vec::new();
        let typed = [
            &self.state_topic,
            &self.brightness_state_topic,
            &self.rgb_state_topic,
            &self.color_temp_state_topic,
            &self.position_topic,
            &self.current_temperature_topic,
            &self.temperature_state_topic,
            &self.mode_state_topic,
            &self.percentage_state_topic,
        ];
        let generic = STATE_TOPIC_KEYS
            .iter()
            .filter_map(|key| self.topics.get(*key));
        for t in typed.into_iter().flatten().chain(generic) {
            if !topics.contains(t) {
                topics.push(t.clone());
            }
        }
        for avty in &self.availability {
            if !topics.contains(&avty.topic) {
                topics.push(avty.topic.clone());
            }
        }
        topics
    }
}

/// Defaults that differ between components sharing one option name.
struct ComponentDefaults {
    state_open: &'static str,
    state_closed: &'static str,
}

fn component_defaults(component: DiscoveryComponent) -> ComponentDefaults {
    match component {
        DiscoveryComponent::Lock => ComponentDefaults {
            state_open: "OPEN",
            state_closed: "closed",
        },
        _ => ComponentDefaults {
            state_open: "open",
            state_closed: "closed",
        },
    }
}

/// Parses a device-based discovery payload into its components.
///
/// Options at the top level (`~`, `state_topic`, `command_topic`, `qos`, availability) are
/// shared by every component that does not set its own; `device` and `origin` always come from
/// the top level. A component given only its platform (`{"p": "sensor"}`) is to be removed.
pub fn parse_device_discovery(
    topic: &DeviceDiscoveryTopic,
    payload: &[u8],
) -> Result<Vec<DeviceComponentEntry>, DiscoveryParseError> {
    if payload.len() > MAX_DISCOVERY_PAYLOAD_BYTES {
        return Err(DiscoveryParseError::TooLarge(payload.len()));
    }
    let raw: Value = serde_json::from_slice(payload)?;
    let top = expand_top_level(raw.as_object().ok_or(DiscoveryParseError::NotAnObject)?);
    let components = top
        .get("components")
        .and_then(Value::as_object)
        .ok_or(DiscoveryParseError::MissingComponents)?;
    if components.len() > MAX_DEVICE_COMPONENTS {
        return Err(DiscoveryParseError::TooManyComponents(components.len()));
    }

    let mut shared = top.clone();
    shared.remove("components");
    let group = topic.group_key();
    let node = Some(topic.object_id.clone());

    let mut out = Vec::with_capacity(components.len());
    for (key, value) in components {
        let Some(entry) = value.as_object() else {
            out.push(DeviceComponentEntry::Invalid {
                key: key.clone(),
                reason: "component must be a JSON object".to_string(),
            });
            continue;
        };
        let entry = expand_top_level(entry);
        let Some(platform) = entry.get("platform").and_then(Value::as_str) else {
            out.push(DeviceComponentEntry::Invalid {
                key: key.clone(),
                reason: "component has no platform ('p')".to_string(),
            });
            continue;
        };
        let Some(component) = DiscoveryComponent::parse(platform) else {
            out.push(DeviceComponentEntry::Invalid {
                key: key.clone(),
                reason: format!("unsupported platform '{platform}'"),
            });
            continue;
        };
        let disc_topic = DiscoveryTopic::grouped(
            topic.prefix.clone(),
            group.clone(),
            component,
            node.clone(),
            key.clone(),
        );
        if entry.len() == 1 {
            out.push(DeviceComponentEntry::Removed(disc_topic));
            continue;
        }
        let mut merged = shared.clone();
        for (k, v) in entry {
            if k == "device" || k == "origin" {
                continue;
            }
            merged.insert(k, v);
        }
        match DiscoveryConfig::from_expanded(&disc_topic, &merged) {
            Ok(config) => out.push(DeviceComponentEntry::Config(Box::new((disc_topic, config)))),
            Err(err) => out.push(DeviceComponentEntry::Invalid {
                key: key.clone(),
                reason: err.to_string(),
            }),
        }
    }
    Ok(out)
}

/// Checks that a topic is a concrete MQTT name rather than a subscription filter.
pub fn validate_concrete_mqtt_topic(field: &str, topic: &str) -> Result<(), DiscoveryParseError> {
    if topic.trim().is_empty() {
        return Err(DiscoveryParseError::InvalidTopic {
            field: field.to_string(),
            topic: topic.to_string(),
            reason: "topic must not be empty".to_string(),
        });
    }
    if topic.contains('#') || topic.contains('+') || topic.contains('\0') {
        return Err(DiscoveryParseError::InvalidTopic {
            field: field.to_string(),
            topic: topic.to_string(),
            reason: "MQTT wildcards ('#', '+') and NUL bytes are forbidden in per-Thing topics"
                .to_string(),
        });
    }
    Ok(())
}

/// Sanitizes an untrusted identifier into a valid Wrath `Path` segment (`[a-z0-9._-]`).
pub fn sanitize_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_dash = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || matches!(lower, '.' | '_' | '-') {
            out.push(lower);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches(['-', '.']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "unnamed".to_string()
    } else {
        trimmed.to_string()
    }
}

fn expand_base_topic(topic: &str, base_topic: Option<&str>) -> String {
    let Some(base) = base_topic else {
        return topic.to_string();
    };
    if let Some(rest) = topic.strip_prefix('~') {
        format!("{base}{rest}")
    } else if let Some(prefix) = topic.strip_suffix('~') {
        format!("{prefix}{base}")
    } else {
        topic.to_string()
    }
}

fn expand_top_level(raw: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in raw {
        let full = expand_abbreviation(k);
        out.insert(full.to_string(), v.clone());
    }
    out
}

fn expand_availability_entry(raw: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in raw {
        let full = match k.as_str() {
            "t" => "topic",
            "pl_avail" => "payload_available",
            "pl_not_avail" => "payload_not_available",
            "val_tpl" => "value_template",
            other => other,
        };
        out.insert(full.to_string(), v.clone());
    }
    out
}

fn parse_device_metadata(raw: &Map<String, Value>) -> DeviceMetadata {
    let mut exp = Map::new();
    for (k, v) in raw {
        let full = match k.as_str() {
            "ids" => "identifiers",
            "cns" => "connections",
            "mf" => "manufacturer",
            "mdl" => "model",
            "sw" => "sw_version",
            "hw" => "hw_version",
            other => other,
        };
        exp.insert(full.to_string(), v.clone());
    }

    let identifiers = match exp.get("identifiers") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    };

    let connections = match exp.get("connections") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|item| {
                let pair = item.as_array()?;
                if pair.len() == 2 {
                    Some((pair[0].as_str()?.to_string(), pair[1].as_str()?.to_string()))
                } else {
                    None
                }
            })
            .collect(),
        _ => Vec::new(),
    };

    let get_s = |k: &str| exp.get(k).and_then(Value::as_str).map(String::from);

    DeviceMetadata {
        identifiers,
        connections,
        name: get_s("name"),
        manufacturer: get_s("manufacturer"),
        model: get_s("model"),
        sw_version: get_s("sw_version"),
        hw_version: get_s("hw_version"),
        via_device: get_s("via_device"),
    }
}

fn parse_origin_metadata(raw: &Map<String, Value>) -> OriginMetadata {
    let get_s = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| raw.get(*k).and_then(Value::as_str))
            .map(String::from)
    };
    OriginMetadata {
        name: get_s(&["name"]),
        sw_version: get_s(&["sw_version", "sw"]),
        support_url: get_s(&["support_url", "url"]),
    }
}

fn expand_abbreviation(key: &str) -> &str {
    match key {
        "act_t" => "action_topic",
        "act_tpl" => "action_template",
        "avty" => "availability",
        "avty_mode" => "availability_mode",
        "avty_t" => "availability_topic",
        "avty_tpl" => "availability_template",
        "b_tpl" => "blue_template",
        "bri_cmd_t" => "brightness_command_topic",
        "bri_cmd_tpl" => "brightness_command_template",
        "bri_scl" => "brightness_scale",
        "bri_stat_t" => "brightness_state_topic",
        "bri_tpl" => "brightness_template",
        "bri_val_tpl" => "brightness_value_template",
        "clr_temp_cmd_t" => "color_temp_command_topic",
        "clr_temp_cmd_tpl" => "color_temp_command_template",
        "clr_temp_k" => "color_temp_kelvin",
        "clr_temp_stat_t" => "color_temp_state_topic",
        "clr_temp_tpl" => "color_temp_template",
        "clr_temp_val_tpl" => "color_temp_value_template",
        "clrm_stat_t" => "color_mode_state_topic",
        "clrm_val_tpl" => "color_mode_value_template",
        "cmd_off_tpl" => "command_off_template",
        "cmd_on_tpl" => "command_on_template",
        "cmd_t" => "command_topic",
        "cmd_tpl" => "command_template",
        "cmps" => "components",
        "cod_arm_req" => "code_arm_required",
        "cod_dis_req" => "code_disarm_required",
        "cod_trig_req" => "code_trigger_required",
        "curr_hum_t" => "current_humidity_topic",
        "curr_hum_tpl" => "current_humidity_template",
        "curr_temp_t" => "current_temperature_topic",
        "curr_temp_tpl" => "current_temperature_template",
        "dev" => "device",
        "dev_cla" => "device_class",
        "e" => "encoding",
        "en" => "enabled_by_default",
        "ent_cat" => "entity_category",
        "fx_cmd_t" => "effect_command_topic",
        "fx_list" => "effect_list",
        "fx_stat_t" => "effect_state_topic",
        "g_tpl" => "green_template",
        "hs_cmd_t" => "hs_command_topic",
        "hs_cmd_tpl" => "hs_command_template",
        "hs_stat_t" => "hs_state_topic",
        "hs_val_tpl" => "hs_value_template",
        "ic" => "icon",
        "json_attr_t" => "json_attributes_topic",
        "json_attr_tpl" => "json_attributes_template",
        "max_hum" => "max_humidity",
        "max_kelvin" => "max_kelvin",
        "max_mirs" => "max_mireds",
        "max_temp" => "max_temp",
        "min_hum" => "min_humidity",
        "min_mirs" => "min_mireds",
        "min_temp" => "min_temp",
        "mode_cmd_t" => "mode_command_topic",
        "mode_cmd_tpl" => "mode_command_template",
        "mode_stat_t" => "mode_state_topic",
        "mode_stat_tpl" => "mode_state_template",
        "o" => "origin",
        "obj_id" => "object_id",
        "on_cmd_type" => "on_command_type",
        "opt" => "optimistic",
        "ops" => "options",
        "p" => "platform",
        "pct_cmd_t" => "percentage_command_topic",
        "pct_cmd_tpl" => "percentage_command_template",
        "pct_stat_t" => "percentage_state_topic",
        "pct_val_tpl" => "percentage_value_template",
        "pl_arm_away" => "payload_arm_away",
        "pl_arm_custom_b" => "payload_arm_custom_bypass",
        "pl_arm_home" => "payload_arm_home",
        "pl_arm_nite" => "payload_arm_night",
        "pl_arm_vacation" => "payload_arm_vacation",
        "pl_avail" => "payload_available",
        "pl_cls" => "payload_close",
        "pl_disarm" => "payload_disarm",
        "pl_lock" => "payload_lock",
        "pl_not_avail" => "payload_not_available",
        "pl_off" => "payload_off",
        "pl_on" => "payload_on",
        "pl_open" => "payload_open",
        "pl_prs" => "payload_press",
        "pl_stop" => "payload_stop",
        "pl_trig" => "payload_trigger",
        "pl_unlk" => "payload_unlock",
        "pos_clsd" => "position_closed",
        "pos_open" => "position_open",
        "pos_t" => "position_topic",
        "pos_tpl" => "position_template",
        "r_tpl" => "red_template",
        "ret" => "retain",
        "rgb_cmd_t" => "rgb_command_topic",
        "rgb_cmd_tpl" => "rgb_command_template",
        "rgb_stat_t" => "rgb_state_topic",
        "rgb_val_tpl" => "rgb_value_template",
        "set_pos_t" => "set_position_topic",
        "set_pos_tpl" => "set_position_template",
        "spd_rng_max" => "speed_range_max",
        "spd_rng_min" => "speed_range_min",
        "stat_cla" => "state_class",
        "stat_closing" => "state_closing",
        "stat_clsd" => "state_closed",
        "stat_jam" => "state_jammed",
        "stat_locked" => "state_locked",
        "stat_locking" => "state_locking",
        "stat_off" => "state_off",
        "stat_on" => "state_on",
        "stat_open" => "state_open",
        "stat_opening" => "state_opening",
        "stat_stopped" => "state_stopped",
        "stat_t" => "state_topic",
        "stat_tpl" => "state_template",
        "stat_unlocked" => "state_unlocked",
        "stat_unlocking" => "state_unlocking",
        "stat_val_tpl" => "state_value_template",
        "sup_clrm" => "supported_color_modes",
        "t_hum_cmd_t" | "hum_cmd_t" => "target_humidity_command_topic",
        "t_hum_cmd_tpl" | "hum_cmd_tpl" => "target_humidity_command_template",
        "t_hum_stat_t" | "hum_stat_t" => "target_humidity_state_topic",
        "t_hum_stat_tpl" | "hum_state_tpl" => "target_humidity_state_template",
        "temp_cmd_t" => "temperature_command_topic",
        "temp_cmd_tpl" => "temperature_command_template",
        "temp_stat_t" => "temperature_state_topic",
        "temp_stat_tpl" => "temperature_state_template",
        "temp_unit" => "temperature_unit",
        "tilt_clsd_val" => "tilt_closed_value",
        "tilt_cmd_t" => "tilt_command_topic",
        "tilt_cmd_tpl" => "tilt_command_template",
        "tilt_max" => "tilt_max",
        "tilt_min" => "tilt_min",
        "tilt_opnd_val" => "tilt_opened_value",
        "tilt_status_t" => "tilt_status_topic",
        "tilt_status_tpl" => "tilt_status_template",
        "uniq_id" => "unique_id",
        "unit_of_meas" => "unit_of_measurement",
        "val_tpl" => "value_template",
        "xy_cmd_t" => "xy_command_topic",
        "xy_cmd_tpl" => "xy_command_template",
        "xy_stat_t" => "xy_state_topic",
        "xy_val_tpl" => "xy_value_template",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_four_and_five_segment_discovery_topics() {
        let t4 = DiscoveryTopic::parse("homeassistant/switch/kitchen_plug/config", "homeassistant")
            .unwrap();
        assert_eq!(t4.component, DiscoveryComponent::Switch);
        assert_eq!(t4.node_id, None);
        assert_eq!(t4.object_id, "kitchen_plug");

        let t5 = DiscoveryTopic::parse(
            "homeassistant/light/0x00158d0001a2b3c4/light/config",
            "homeassistant",
        )
        .unwrap();
        assert_eq!(t5.component, DiscoveryComponent::Light);
        assert_eq!(t5.node_id.as_deref(), Some("0x00158d0001a2b3c4"));
        assert_eq!(t5.object_id, "light");

        assert!(DiscoveryTopic::parse("other/light/a/config", "homeassistant").is_none());
        assert!(DiscoveryTopic::parse("homeassistant/light/a/state", "homeassistant").is_none());
    }

    #[test]
    fn expands_abbreviations_and_tilde_base_topic() {
        let topic =
            DiscoveryTopic::parse("homeassistant/switch/tasmota_01/relay/config", "homeassistant")
                .unwrap();
        let payload = br#"{
            "~": "tasmota/plug01",
            "name": "Desk Plug",
            "uniq_id": "tasmota_plug01_rl1",
            "stat_t": "~/stat/POWER",
            "cmd_t": "~/cmnd/POWER",
            "avty_t": "~/tele/LWT",
            "pl_avail": "Online",
            "pl_not_avail": "Offline",
            "pl_on": "ON",
            "pl_off": "OFF",
            "dev": {
                "ids": ["tasmota_plug01"],
                "name": "Desk Plug",
                "mf": "Tasmota",
                "mdl": "Generic"
            }
        }"#;
        let cfg = DiscoveryConfig::parse_json(&topic, payload).unwrap();
        assert_eq!(cfg.unique_id, "tasmota_plug01_rl1");
        assert_eq!(cfg.state_topic.as_deref(), Some("tasmota/plug01/stat/POWER"));
        assert_eq!(
            cfg.command_topic.as_deref(),
            Some("tasmota/plug01/cmnd/POWER")
        );
        assert_eq!(cfg.availability.len(), 1);
        assert_eq!(cfg.availability[0].topic, "tasmota/plug01/tele/LWT");
        assert_eq!(cfg.availability[0].payload_available, "Online");
        assert_eq!(
            cfg.device.as_ref().and_then(|d| d.manufacturer.as_deref()),
            Some("Tasmota")
        );
    }

    #[test]
    fn every_new_component_parses_from_its_discovery_topic() {
        for (raw, component) in [
            ("valve", DiscoveryComponent::Valve),
            ("alarm_control_panel", DiscoveryComponent::AlarmControlPanel),
            ("number", DiscoveryComponent::Number),
            ("select", DiscoveryComponent::Select),
            ("scene", DiscoveryComponent::Scene),
            ("humidifier", DiscoveryComponent::Humidifier),
            ("fan", DiscoveryComponent::Fan),
        ] {
            let topic =
                DiscoveryTopic::parse(&format!("homeassistant/{raw}/x/config"), "homeassistant")
                    .unwrap();
            assert_eq!(topic.component, component);
            assert_eq!(component.as_str(), raw);
        }
        assert!(DiscoveryTopic::parse("homeassistant/vacuum/x/config", "homeassistant").is_none());
        for critical in [
            DiscoveryComponent::Lock,
            DiscoveryComponent::Cover,
            DiscoveryComponent::Valve,
            DiscoveryComponent::AlarmControlPanel,
        ] {
            assert!(critical.is_critical());
        }
        assert!(!DiscoveryComponent::Switch.is_critical());
    }

    #[test]
    fn generic_topics_are_expanded_validated_and_subscribed() {
        let topic = DiscoveryTopic::parse("homeassistant/light/l/config", "homeassistant").unwrap();
        let cfg = DiscoveryConfig::parse_json(
            &topic,
            br#"{"~":"lamp","cmd_t":"~/set","hs_stat_t":"~/hs","hs_cmd_t":"~/hs/set",
                 "json_attr_t":"~/attrs","sup_clrm":["hs"],"opt":false}"#,
        )
        .unwrap();
        assert_eq!(cfg.topic("hs_command_topic"), Some("lamp/hs/set"));
        assert_eq!(cfg.option_strings("supported_color_modes"), vec!["hs"]);
        assert_eq!(cfg.optimistic, Some(false));
        let subs = cfg.subscribed_topics();
        assert!(subs.contains(&"lamp/hs".to_string()));
        assert!(!subs.contains(&"lamp/attrs".to_string()), "attributes are not read");
        assert!(!subs.contains(&"lamp/hs/set".to_string()));

        let hostile = DiscoveryConfig::parse_json(&topic, br##"{"hs_stat_t":"a/#"}"##);
        assert!(matches!(
            hostile,
            Err(DiscoveryParseError::InvalidTopic { .. })
        ));
    }

    #[test]
    fn device_discovery_shares_top_level_options_and_marks_removals() {
        let topic =
            DeviceDiscoveryTopic::parse("homeassistant/device/plug/config", "homeassistant")
                .unwrap();
        assert_eq!(topic.group_key(), "homeassistant/device/plug");
        assert!(DeviceDiscoveryTopic::parse("homeassistant/switch/a/config", "homeassistant")
            .is_none());
        let entries = parse_device_discovery(
            &topic,
            br#"{"dev":{"ids":"plug"},"o":{"name":"Zigbee2MQTT","sw":"2.0"},"~":"p","stat_t":"~/s",
                 "qos":1,"cmps":{"a":{"p":"switch","cmd_t":"~/a/set","uniq_id":"a"},
                                 "b":{"p":"sensor"},
                                 "c":{"p":"vacuum","uniq_id":"c"}}}"#,
        )
        .unwrap();
        assert_eq!(entries.len(), 3);
        let mut saw_config = false;
        let mut saw_removed = false;
        let mut saw_invalid = false;
        for entry in entries {
            match entry {
                DeviceComponentEntry::Config(boxed) => {
                    let (t, cfg) = *boxed;
                    assert_eq!(t.topic_key(), "homeassistant/device/plug#switch/a");
                    assert_eq!(cfg.state_topic.as_deref(), Some("p/s"));
                    assert_eq!(cfg.command_topic.as_deref(), Some("p/a/set"));
                    assert_eq!(cfg.qos, 1);
                    assert!(cfg.is_from_zigbee2mqtt());
                    saw_config = true;
                }
                DeviceComponentEntry::Removed(t) => {
                    assert_eq!(t.component, DiscoveryComponent::Sensor);
                    saw_removed = true;
                }
                DeviceComponentEntry::Invalid { key, .. } => {
                    assert_eq!(key, "c");
                    saw_invalid = true;
                }
            }
        }
        assert!(saw_config && saw_removed && saw_invalid);
    }

    #[test]
    fn oversized_payloads_and_component_floods_are_refused() {
        let topic = DiscoveryTopic::parse("homeassistant/switch/x/config", "homeassistant").unwrap();
        let big = vec![b' '; MAX_DISCOVERY_PAYLOAD_BYTES + 1];
        assert!(matches!(
            DiscoveryConfig::parse_json(&topic, &big),
            Err(DiscoveryParseError::TooLarge(_))
        ));
        let device =
            DeviceDiscoveryTopic::parse("homeassistant/device/d/config", "homeassistant").unwrap();
        let cmps: Map<String, Value> = (0..=MAX_DEVICE_COMPONENTS)
            .map(|i| (format!("c{i}"), serde_json::json!({"p": "sensor", "stat_t": "x"})))
            .collect();
        let payload = serde_json::to_vec(&serde_json::json!({"dev": {}, "cmps": cmps})).unwrap();
        assert!(matches!(
            parse_device_discovery(&device, &payload),
            Err(DiscoveryParseError::TooManyComponents(_))
        ));
    }

    #[test]
    fn zigbee2mqtt_payloads_are_recognised_by_origin_identifiers_or_unique_id() {
        let topic = DiscoveryTopic::parse("homeassistant/switch/x/config", "homeassistant").unwrap();
        let by_origin =
            DiscoveryConfig::parse_json(&topic, br#"{"o":{"name":"Zigbee2MQTT"}}"#).unwrap();
        assert!(by_origin.is_from_zigbee2mqtt());
        let by_ids = DiscoveryConfig::parse_json(
            &topic,
            br#"{"dev":{"ids":["zigbee2mqtt_0x1234"]}}"#,
        )
        .unwrap();
        assert!(by_ids.is_from_zigbee2mqtt());
        let by_uid =
            DiscoveryConfig::parse_json(&topic, br#"{"uniq_id":"0x1234_light_zigbee2mqtt"}"#)
                .unwrap();
        assert!(by_uid.is_from_zigbee2mqtt());
        let tasmota =
            DiscoveryConfig::parse_json(&topic, br#"{"o":{"name":"Tasmota"},"uniq_id":"t1"}"#)
                .unwrap();
        assert!(!tasmota.is_from_zigbee2mqtt());
    }
}