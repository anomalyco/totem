//! Clean-room Home Assistant MQTT Discovery topic & configuration parser.
//!
//! Parses `<discovery_prefix>/<component>/[<node_id>/]<object_id>/config` topics,
//! expands HA's abbreviated keys and `~` base-topic shorthand, extracts device metadata,
//! availability topics, and component-specific state/command topics.
//!
//! Reference: Home Assistant MQTT Discovery specification
//! <https://www.home-assistant.io/integrations/mqtt/#mqtt-discovery>

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use totem_adapter_sdk::totem_core::Path;

/// Supported Home Assistant MQTT Discovery component types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
}

impl DiscoveryComponent {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "light" => Some(Self::Light),
            "switch" => Some(Self::Switch),
            "sensor" => Some(Self::Sensor),
            "binary_sensor" => Some(Self::BinarySensor),
            "cover" => Some(Self::Cover),
            "lock" => Some(Self::Lock),
            "climate" => Some(Self::Climate),
            "button" => Some(Self::Button),
            "fan" => Some(Self::Fan),
            _ => None,
        }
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
        }
    }
}

/// Parsed Home Assistant MQTT Discovery topic.
///
/// Grammar: `<discovery_prefix>/<component>/[<node_id>/]<object_id>/config`
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DiscoveryTopic {
    pub prefix: String,
    pub component: DiscoveryComponent,
    pub node_id: Option<String>,
    pub object_id: String,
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
            }),
            [comp, node_id, object_id, "config"]
                if !node_id.is_empty() && !object_id.is_empty() =>
            {
                Some(Self {
                    prefix: prefix.to_string(),
                    component: DiscoveryComponent::parse(comp)?,
                    node_id: Some((*node_id).to_string()),
                    object_id: (*object_id).to_string(),
                })
            }
            _ => None,
        }
    }

    /// Canonical key identifying this discovery topic slot.
    pub fn topic_key(&self) -> String {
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
}

impl DiscoveryConfig {
    /// Parses a discovery JSON payload, expanding abbreviations and `~` base topics.
    pub fn parse_json(
        topic: &DiscoveryTopic,
        payload: &[u8],
    ) -> Result<Self, DiscoveryParseError> {
        let raw_value: Value = serde_json::from_slice(payload)?;
        let raw_obj = raw_value
            .as_object()
            .ok_or(DiscoveryParseError::NotAnObject)?;

        let expanded = expand_top_level(raw_obj);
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

        let config = Self {
            component: topic.component,
            unique_id,
            name: get_str("name"),
            object_id: get_str("object_id").unwrap_or_else(|| topic.object_id.clone()),
            device_class: get_str("device_class"),
            unit_of_measurement: get_str("unit_of_measurement"),
            light_schema: get_str("schema").unwrap_or_else(|| "basic".to_string()),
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
            state_open: get_str("state_open").unwrap_or_else(|| "open".to_string()),
            state_closed: get_str("state_closed").unwrap_or_else(|| "closed".to_string()),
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
        };
        config.validate_topics()?;
        Ok(config)
    }

    /// Rejects empty topics or MQTT wildcards (`#` / `+`) in per-Thing topics so a hostile
    /// discovery payload cannot subscribe to `#` and eavesdrop or amplify broker traffic.
    pub fn validate_topics(&self) -> Result<(), DiscoveryParseError> {
        let named_topics: [(&str, Option<&str>); 18] = [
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
            ("availability_topic", None),
        ];

        for (field, maybe_topic) in named_topics {
            if let Some(t) = maybe_topic {
                validate_concrete_mqtt_topic(field, t)?;
            }
        }
        for avty in &self.availability {
            validate_concrete_mqtt_topic("availability.topic", &avty.topic)?;
        }
        Ok(())
    }

    /// Derives a valid nested Totem [`Path`] under `owned_prefix`.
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
        let mut topics = Vec::new();
        let candidates = [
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
        for t in candidates.into_iter().flatten() {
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

fn validate_concrete_mqtt_topic(field: &str, topic: &str) -> Result<(), DiscoveryParseError> {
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

/// Sanitizes an untrusted identifier into a valid Totem `Path` segment (`[a-z0-9._-]`).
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

fn expand_abbreviation(key: &str) -> &str {
    match key {
        "avty" => "availability",
        "avty_mode" => "availability_mode",
        "avty_t" => "availability_topic",
        "avty_tpl" => "availability_template",
        "bri_cmd_t" => "brightness_command_topic",
        "bri_scl" => "brightness_scale",
        "bri_stat_t" => "brightness_state_topic",
        "bri_val_tpl" => "brightness_value_template",
        "clr_temp_cmd_t" => "color_temp_command_topic",
        "clr_temp_stat_t" => "color_temp_state_topic",
        "cmd_t" => "command_topic",
        "curr_temp_t" => "current_temperature_topic",
        "curr_temp_tpl" => "current_temperature_template",
        "dev" => "device",
        "dev_cla" => "device_class",
        "ent_cat" => "entity_category",
        "ic" => "icon",
        "mode_cmd_t" => "mode_command_topic",
        "mode_stat_t" => "mode_state_topic",
        "obj_id" => "object_id",
        "pct_cmd_t" => "percentage_command_topic",
        "pct_stat_t" => "percentage_state_topic",
        "pct_val_tpl" => "percentage_value_template",
        "pl_avail" => "payload_available",
        "pl_cls" => "payload_close",
        "pl_lock" => "payload_lock",
        "pl_not_avail" => "payload_not_available",
        "pl_off" => "payload_off",
        "pl_on" => "payload_on",
        "pl_open" => "payload_open",
        "pl_prs" => "payload_press",
        "pl_stop" => "payload_stop",
        "pl_unlk" => "payload_unlock",
        "pos_t" => "position_topic",
        "ret" => "retain",
        "rgb_cmd_t" => "rgb_command_topic",
        "rgb_stat_t" => "rgb_state_topic",
        "set_pos_t" => "set_position_topic",
        "stat_cla" => "state_class",
        "stat_clsd" => "state_closed",
        "stat_locked" => "state_locked",
        "stat_off" => "state_off",
        "stat_on" => "state_on",
        "stat_open" => "state_open",
        "stat_t" => "state_topic",
        "stat_unlocked" => "state_unlocked",
        "temp_cmd_t" => "temperature_command_topic",
        "temp_stat_t" => "temperature_state_topic",
        "uniq_id" => "unique_id",
        "unit_of_meas" => "unit_of_measurement",
        "val_tpl" => "value_template",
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
}
