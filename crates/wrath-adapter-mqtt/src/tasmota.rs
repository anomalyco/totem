//! Clean-room Tasmota native discovery.
//!
//! Current Tasmota firmware (with `SetOption19 0`, its default) announces itself on
//! `tasmota/discovery/<MAC>/config` and its sensors on `tasmota/discovery/<MAC>/sensors`, in
//! its own compact format rather than Home Assistant's. This module reads both and turns each
//! relay, light, shutter and sensor reading into a Home Assistant style discovery payload, so
//! the rest of the adapter (validation, mounting, traits, Critical rules) treats a Tasmota
//! device exactly like any other.
//!
//! Pure: no I/O. Reference: Tasmota's public documentation of its MQTT topics, commands
//! (`POWER<n>`, `Dimmer`, `CT`, `Color2`, `ShutterOpen<n>`, `ShutterPosition<n>`, `Backlog`)
//! and its discovery message fields.

use serde_json::{json, Map, Value};
use thiserror::Error;

use crate::discovery::{
    sanitize_segment, DiscoveryComponent, DiscoveryTopic, MAX_DISCOVERY_PAYLOAD_BYTES,
};

/// Most relays read from one device.
pub const MAX_TASMOTA_RELAYS: usize = 32;

/// Most sensor readings mounted from one device.
pub const MAX_TASMOTA_SENSOR_READINGS: usize = 64;

/// Which Tasmota discovery message a topic carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TasmotaKind {
    Config,
    Sensors,
}

/// A parsed `tasmota/discovery/<MAC>/(config|sensors)` topic.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TasmotaTopic {
    pub prefix: String,
    pub mac: String,
    pub kind: TasmotaKind,
}

impl TasmotaTopic {
    /// Parses `topic` against the discovery prefix (`tasmota/discovery`).
    pub fn parse(topic: &str, prefix: &str) -> Option<Self> {
        let prefix = prefix.trim_matches('/');
        let rest = topic.strip_prefix(prefix)?.strip_prefix('/')?;
        let (mac, kind) = rest.split_once('/')?;
        let kind = match kind {
            "config" => TasmotaKind::Config,
            "sensors" => TasmotaKind::Sensors,
            _ => return None,
        };
        if mac.len() != 12 || !mac.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        Some(Self {
            prefix: prefix.to_string(),
            mac: mac.to_ascii_uppercase(),
            kind,
        })
    }

    /// The group key for this device's relays and lights.
    pub fn config_group(&self) -> String {
        format!("{}/{}/config", self.prefix, self.mac)
    }

    /// The group key for this device's sensor readings.
    pub fn sensors_group(&self) -> String {
        format!("{}/{}/sensors", self.prefix, self.mac)
    }
}

/// Why a Tasmota discovery message could not be read.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TasmotaError {
    #[error("Tasmota discovery payload is not valid JSON: {0}")]
    InvalidJson(String),
    #[error("Tasmota discovery payload must be a JSON object")]
    NotAnObject,
    #[error("Tasmota discovery payload is missing '{0}'")]
    Missing(&'static str),
    #[error("Tasmota discovery payload is for {payload}, not {topic}")]
    MacMismatch { topic: String, payload: String },
    #[error("Tasmota discovery payload of {0} bytes is too large")]
    TooLarge(usize),
    #[error("Tasmota topic '{0}' is not usable")]
    BadTopic(String),
}

/// A Tasmota device as its `config` message describes it.
#[derive(Debug, Clone, PartialEq)]
pub struct TasmotaDevice {
    pub mac: String,
    pub topic: String,
    pub full_topic: String,
    pub prefixes: [String; 3],
    pub hostname: String,
    pub device_name: String,
    pub friendly_names: Vec<Option<String>>,
    pub model: Option<String>,
    pub sw_version: Option<String>,
    pub online: String,
    pub offline: String,
    pub state_off: String,
    pub state_on: String,
    pub relays: Vec<u64>,
    pub light_subtype: u64,
    /// `SetOption4`: state reported on `stat/<topic>/POWER<n>` instead of `RESULT`.
    pub result_as_command: bool,
}

fn decode(payload: &[u8]) -> Result<Map<String, Value>, TasmotaError> {
    if payload.len() > MAX_DISCOVERY_PAYLOAD_BYTES {
        return Err(TasmotaError::TooLarge(payload.len()));
    }
    let value: Value =
        serde_json::from_slice(payload).map_err(|e| TasmotaError::InvalidJson(e.to_string()))?;
    match value {
        Value::Object(obj) => Ok(obj),
        _ => Err(TasmotaError::NotAnObject),
    }
}

/// Reads a device's `config` message published under `topic`.
pub fn parse_config(topic: &TasmotaTopic, payload: &[u8]) -> Result<TasmotaDevice, TasmotaError> {
    let obj = decode(payload)?;
    let s = |k: &str| obj.get(k).and_then(Value::as_str).map(String::from);
    let mac = s("mac")
        .ok_or(TasmotaError::Missing("mac"))?
        .to_ascii_uppercase();
    if mac != topic.mac {
        return Err(TasmotaError::MacMismatch {
            topic: topic.mac.clone(),
            payload: mac,
        });
    }
    let device_topic = s("t").ok_or(TasmotaError::Missing("t"))?;
    let full_topic = s("ft").ok_or(TasmotaError::Missing("ft"))?;
    let prefixes = match obj.get("tp").and_then(Value::as_array) {
        Some(tp) if tp.len() >= 3 => {
            let p = |i: usize| tp[i].as_str().map(String::from);
            [
                p(0).ok_or(TasmotaError::Missing("tp"))?,
                p(1).ok_or(TasmotaError::Missing("tp"))?,
                p(2).ok_or(TasmotaError::Missing("tp"))?,
            ]
        }
        _ => return Err(TasmotaError::Missing("tp")),
    };
    let state = obj.get("state").and_then(Value::as_array);
    let word = |i: usize, default: &str| {
        state
            .and_then(|st| st.get(i))
            .and_then(Value::as_str)
            .unwrap_or(default)
            .to_string()
    };
    let relays: Vec<u64> = obj
        .get("rl")
        .and_then(Value::as_array)
        .map(|rl| {
            rl.iter()
                .take(MAX_TASMOTA_RELAYS)
                .map(|v| v.as_u64().unwrap_or(0))
                .collect()
        })
        .unwrap_or_default();
    let friendly_names = obj
        .get("fn")
        .and_then(Value::as_array)
        .map(|names| {
            names
                .iter()
                .take(MAX_TASMOTA_RELAYS)
                .map(|v| v.as_str().map(String::from).filter(|n| !n.is_empty()))
                .collect()
        })
        .unwrap_or_default();
    let so4 = obj
        .get("so")
        .and_then(|so| so.get("4"))
        .and_then(Value::as_u64)
        == Some(1);
    let hostname = s("hn").unwrap_or_else(|| device_topic.clone());
    Ok(TasmotaDevice {
        device_name: s("dn").unwrap_or_else(|| hostname.clone()),
        hostname,
        mac,
        topic: device_topic,
        full_topic,
        prefixes,
        friendly_names,
        model: s("md"),
        sw_version: s("sw"),
        online: s("onln").unwrap_or_else(|| "Online".to_string()),
        offline: s("ofln").unwrap_or_else(|| "Offline".to_string()),
        state_off: word(0, "OFF"),
        state_on: word(1, "ON"),
        relays,
        light_subtype: obj.get("lt_st").and_then(Value::as_u64).unwrap_or(0),
        result_as_command: so4,
    })
}

impl TasmotaDevice {
    /// `<prefix>/<topic>/` for prefix 0 (`cmnd`), 1 (`stat`) or 2 (`tele`).
    fn base(&self, prefix: usize) -> Result<String, TasmotaError> {
        let id = &self.mac[self.mac.len().saturating_sub(6)..];
        let mut out = self
            .full_topic
            .replace("%prefix%", &self.prefixes[prefix])
            .replace("%topic%", &self.topic)
            .replace("%hostname%", &self.hostname)
            .replace("%id%", id);
        if !out.ends_with('/') {
            out.push('/');
        }
        if out.contains('%') || out.contains('#') || out.contains('+') || out.starts_with('/') {
            return Err(TasmotaError::BadTopic(out));
        }
        Ok(out)
    }

    fn device_block(&self) -> Value {
        let mut dev = json!({
            "ids": [self.mac.clone()],
            "cns": [["mac", self.mac.clone()]],
            "name": self.device_name,
            "mf": "Tasmota",
        });
        if let Some(model) = &self.model {
            dev["mdl"] = json!(model);
        }
        if let Some(sw) = &self.sw_version {
            dev["sw"] = json!(sw);
        }
        dev
    }

    fn common(
        &self,
        unique_id: String,
        name: String,
        object_id: String,
    ) -> Result<Map<String, Value>, TasmotaError> {
        let mut m = Map::new();
        m.insert("unique_id".into(), json!(unique_id));
        m.insert("name".into(), json!(name));
        m.insert("object_id".into(), json!(object_id));
        m.insert("device".into(), self.device_block());
        m.insert("origin".into(), json!({ "name": "Tasmota" }));
        m.insert(
            "availability_topic".into(),
            json!(format!("{}LWT", self.base(2)?)),
        );
        m.insert("payload_available".into(), json!(self.online));
        m.insert("payload_not_available".into(), json!(self.offline));
        Ok(m)
    }

    /// The `POWER` key relay `index` (from 0) reports under.
    fn power_key(&self, index: usize) -> String {
        let powered = self.relays.iter().filter(|r| matches!(r, 1 | 2)).count();
        if powered == 1 {
            "POWER".to_string()
        } else {
            format!("POWER{}", index + 1)
        }
    }

    fn name_for(&self, index: usize, fallback: &str) -> String {
        self.friendly_names
            .get(index)
            .cloned()
            .flatten()
            .unwrap_or_else(|| format!("{} {fallback}", self.device_name))
    }

    /// Every relay, light and shutter as a Home Assistant style discovery entity.
    pub fn entities(
        &self,
        group: &str,
        prefix: &str,
    ) -> Result<Vec<(DiscoveryTopic, Value)>, TasmotaError> {
        let cmnd = self.base(0)?;
        let stat = self.base(1)?;
        let mut out = Vec::new();
        let mut shutters = 0usize;
        for (index, kind) in self.relays.iter().enumerate() {
            let n = index + 1;
            let power = self.power_key(index);
            let (state_topic, value_template) = if self.result_as_command {
                (format!("{stat}{power}"), None)
            } else {
                (
                    format!("{stat}RESULT"),
                    Some(format!("{{{{ value_json.{power} }}}}")),
                )
            };
            let entity = match kind {
                1 => {
                    let object_id = format!("relay_{n}");
                    let mut m = self.common(
                        format!("{}_switch_relay_{n}", self.mac),
                        self.name_for(index, &format!("Relay {n}")),
                        object_id.clone(),
                    )?;
                    m.insert("command_topic".into(), json!(format!("{cmnd}{power}")));
                    m.insert("state_topic".into(), json!(state_topic));
                    if let Some(tpl) = value_template {
                        m.insert("value_template".into(), json!(tpl));
                    }
                    m.insert("payload_on".into(), json!(self.state_on));
                    m.insert("payload_off".into(), json!(self.state_off));
                    (DiscoveryComponent::Switch, object_id, m)
                }
                2 => {
                    let object_id = format!("light_{n}");
                    let mut m = self.common(
                        format!("{}_light_light_{n}", self.mac),
                        self.name_for(index, &format!("Light {n}")),
                        object_id.clone(),
                    )?;
                    m.insert("command_topic".into(), json!(format!("{cmnd}{power}")));
                    m.insert("state_topic".into(), json!(state_topic));
                    if let Some(tpl) = value_template {
                        m.insert("state_value_template".into(), json!(tpl));
                    }
                    m.insert("payload_on".into(), json!(self.state_on));
                    m.insert("payload_off".into(), json!(self.state_off));
                    let result = format!("{stat}RESULT");
                    let sub = self.light_subtype;
                    if sub >= 1 {
                        m.insert(
                            "brightness_command_topic".into(),
                            json!(format!("{cmnd}Dimmer")),
                        );
                        m.insert("brightness_state_topic".into(), json!(result));
                        m.insert(
                            "brightness_value_template".into(),
                            json!("{{ value_json.Dimmer }}"),
                        );
                        m.insert("brightness_scale".into(), json!(100));
                    }
                    if sub == 2 || sub >= 5 {
                        m.insert(
                            "color_temp_command_topic".into(),
                            json!(format!("{cmnd}CT")),
                        );
                        m.insert("color_temp_state_topic".into(), json!(result));
                        m.insert(
                            "color_temp_value_template".into(),
                            json!("{{ value_json.CT }}"),
                        );
                        m.insert("min_mireds".into(), json!(153));
                        m.insert("max_mireds".into(), json!(500));
                    }
                    if sub >= 3 {
                        m.insert("rgb_command_topic".into(), json!(format!("{cmnd}Color2")));
                        m.insert("hs_state_topic".into(), json!(result));
                        m.insert(
                            "hs_value_template".into(),
                            json!("{{ value_json.HSBColor }}"),
                        );
                    }
                    (DiscoveryComponent::Light, object_id, m)
                }
                3 => {
                    // Two relays drive one shutter; the second of a pair adds nothing.
                    if shutters * 2 > self.relays[..index].iter().filter(|r| **r == 3).count() {
                        continue;
                    }
                    shutters += 1;
                    let s = shutters;
                    let object_id = format!("shutter_{s}");
                    let mut m = self.common(
                        format!("{}_cover_shutter_{s}", self.mac),
                        self.name_for(index, &format!("Shutter {s}")),
                        object_id.clone(),
                    )?;
                    m.insert("command_topic".into(), json!(format!("{cmnd}Backlog")));
                    m.insert("payload_open".into(), json!(format!("ShutterOpen{s}")));
                    m.insert("payload_close".into(), json!(format!("ShutterClose{s}")));
                    m.insert("payload_stop".into(), json!(format!("ShutterStop{s}")));
                    m.insert(
                        "set_position_topic".into(),
                        json!(format!("{cmnd}ShutterPosition{s}")),
                    );
                    m.insert("position_topic".into(), json!(format!("{stat}RESULT")));
                    m.insert(
                        "position_template".into(),
                        json!(format!("{{{{ value_json.Shutter{s}.Position }}}}")),
                    );
                    (DiscoveryComponent::Cover, object_id, m)
                }
                _ => continue,
            };
            let (component, object_id, payload) = entity;
            out.push((
                DiscoveryTopic::grouped(
                    prefix,
                    group,
                    component,
                    Some(self.mac.clone()),
                    object_id,
                ),
                Value::Object(payload),
            ));
        }
        Ok(out)
    }

    /// Every numeric reading in a `sensors` message as a sensor entity.
    pub fn sensor_entities(
        &self,
        group: &str,
        prefix: &str,
        payload: &[u8],
    ) -> Result<Vec<(DiscoveryTopic, Value)>, TasmotaError> {
        let obj = decode(payload)?;
        let sn = obj
            .get("sn")
            .and_then(Value::as_object)
            .ok_or(TasmotaError::Missing("sn"))?;
        let temp_unit = match sn.get("TempUnit").and_then(Value::as_str) {
            Some("F") => "°F",
            _ => "°C",
        };
        let pressure_unit = sn
            .get("PressureUnit")
            .and_then(Value::as_str)
            .unwrap_or("hPa")
            .to_string();
        let tele = self.base(2)?;
        let mut out = Vec::new();
        for (sensor, readings) in sn {
            let Some(readings) = readings.as_object() else {
                continue;
            };
            if !valid_key(sensor) {
                continue;
            }
            for (quantity, value) in readings {
                if !value.is_number() || !valid_key(quantity) {
                    continue;
                }
                let Some((device_class, unit)) =
                    quantity_class(quantity, temp_unit, &pressure_unit)
                else {
                    continue;
                };
                if out.len() >= MAX_TASMOTA_SENSOR_READINGS {
                    return Ok(out);
                }
                let object_id = sanitize_segment(&format!("{sensor}_{quantity}"));
                let mut m = self.common(
                    format!("{}_sensor_sensor_{sensor}_{quantity}", self.mac),
                    format!("{} {sensor} {quantity}", self.device_name),
                    object_id.clone(),
                )?;
                m.insert("state_topic".into(), json!(format!("{tele}SENSOR")));
                m.insert(
                    "value_template".into(),
                    json!(format!("{{{{ value_json['{sensor}']['{quantity}'] }}}}")),
                );
                if let Some(dc) = device_class {
                    m.insert("device_class".into(), json!(dc));
                }
                m.insert("unit_of_measurement".into(), json!(unit));
                out.push((
                    DiscoveryTopic::grouped(
                        prefix,
                        group,
                        DiscoveryComponent::Sensor,
                        Some(self.mac.clone()),
                        object_id,
                    ),
                    Value::Object(m),
                ));
            }
        }
        Ok(out)
    }
}

/// A sensor or reading name safe to quote inside a value template.
fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// The HA device class and unit of a Tasmota reading.
fn quantity_class(
    quantity: &str,
    temp_unit: &'static str,
    pressure_unit: &str,
) -> Option<(Option<&'static str>, String)> {
    Some(match quantity {
        "Temperature" | "DewPoint" => (Some("temperature"), temp_unit.to_string()),
        "Humidity" => (Some("humidity"), "%".to_string()),
        "Pressure" => (Some("pressure"), pressure_unit.to_string()),
        "Illuminance" => (Some("illuminance"), "lx".to_string()),
        "Power" => (Some("power"), "W".to_string()),
        "Total" => (Some("energy"), "kWh".to_string()),
        "Voltage" => (Some("voltage"), "V".to_string()),
        "Current" => (Some("current"), "A".to_string()),
        "CarbonDioxide" | "eCO2" => (Some("carbon_dioxide"), "ppm".to_string()),
        "Battery" => (Some("battery"), "%".to_string()),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::DiscoveryConfig;
    use crate::template::evaluate_value_template;

    fn topic() -> TasmotaTopic {
        TasmotaTopic::parse("tasmota/discovery/A1B2C3D4E5F6/config", "tasmota/discovery").unwrap()
    }

    const CONFIG: &[u8] = br#"{"dn":"Desk","fn":["Lamp",null],"hn":"desk","mac":"A1B2C3D4E5F6",
        "ofln":"Offline","onln":"Online","state":["OFF","ON","TOGGLE","HOLD"],"t":"desk",
        "ft":"%prefix%/%topic%/","tp":["cmnd","stat","tele"],"rl":[1,1,0,0],"so":{"4":0},"lt_st":0}"#;

    #[test]
    fn parses_topics_and_rejects_anything_else() {
        assert_eq!(topic().kind, TasmotaKind::Config);
        let sensors = TasmotaTopic::parse(
            "tasmota/discovery/a1b2c3d4e5f6/sensors",
            "tasmota/discovery",
        )
        .unwrap();
        assert_eq!(sensors.mac, "A1B2C3D4E5F6");
        assert_eq!(sensors.kind, TasmotaKind::Sensors);
        assert!(TasmotaTopic::parse("tasmota/discovery/XYZ/config", "tasmota/discovery").is_none());
        assert!(
            TasmotaTopic::parse("tasmota/discovery/A1B2C3D4E5F6/other", "tasmota/discovery")
                .is_none()
        );
    }

    #[test]
    fn relays_become_switches_with_their_own_power_key() {
        let device = parse_config(&topic(), CONFIG).unwrap();
        let entities = device.entities("g", "tasmota/discovery").unwrap();
        assert_eq!(entities.len(), 2);
        let (t, payload) = &entities[1];
        assert_eq!(t.component, DiscoveryComponent::Switch);
        let cfg = DiscoveryConfig::from_value(t, payload).unwrap();
        assert_eq!(cfg.command_topic.as_deref(), Some("cmnd/desk/POWER2"));
        assert_eq!(cfg.state_topic.as_deref(), Some("stat/desk/RESULT"));
        assert_eq!(cfg.availability[0].topic, "tele/desk/LWT");
        assert_eq!(cfg.name.as_deref(), Some("Desk Relay 2"));
        assert_eq!(cfg.unique_id, "A1B2C3D4E5F6_switch_relay_2");
        assert_eq!(
            evaluate_value_template(cfg.value_template.as_deref().unwrap(), r#"{"POWER2":"ON"}"#)
                .unwrap(),
            json!("ON")
        );
    }

    #[test]
    fn a_single_relay_reports_plain_power_and_so4_uses_the_power_topic() {
        let one = br#"{"mac":"A1B2C3D4E5F6","t":"plug","ft":"%prefix%/%topic%/","tp":["cmnd","stat","tele"],"rl":[1,0],"so":{"4":1}}"#;
        let device = parse_config(&topic(), one).unwrap();
        let entities = device.entities("g", "p").unwrap();
        let cfg = DiscoveryConfig::from_value(&entities[0].0, &entities[0].1).unwrap();
        assert_eq!(cfg.command_topic.as_deref(), Some("cmnd/plug/POWER"));
        assert_eq!(cfg.state_topic.as_deref(), Some("stat/plug/POWER"));
        assert!(cfg.value_template.is_none());
    }

    #[test]
    fn a_hostile_full_topic_or_wrong_mac_is_refused() {
        let wrong_mac =
            br#"{"mac":"000000000000","t":"x","ft":"%prefix%/%topic%/","tp":["c","s","t"]}"#;
        assert!(matches!(
            parse_config(&topic(), wrong_mac),
            Err(TasmotaError::MacMismatch { .. })
        ));
        let wildcard = br##"{"mac":"A1B2C3D4E5F6","t":"#","ft":"%prefix%/%topic%/","tp":["c","s","t"],"rl":[1]}"##;
        let device = parse_config(&topic(), wildcard).unwrap();
        assert!(matches!(
            device.entities("g", "p"),
            Err(TasmotaError::BadTopic(_))
        ));
        assert!(matches!(
            parse_config(&topic(), b"[1]"),
            Err(TasmotaError::NotAnObject)
        ));
    }

    #[test]
    fn sensors_become_readings_with_device_classes() {
        let device = parse_config(&topic(), CONFIG).unwrap();
        let entities = device
            .sensor_entities(
                "g",
                "p",
                br#"{"sn":{"Time":"x","DS18B20-1":{"Id":"01","Temperature":71.6},"ENERGY":{"Total":1.5,"Today":0.2,"Power":[1,2]},"TempUnit":"F"},"ver":1}"#,
            )
            .unwrap();
        assert_eq!(entities.len(), 2);
        let temp = entities
            .iter()
            .map(|(t, p)| DiscoveryConfig::from_value(t, p).unwrap())
            .find(|c| c.device_class.as_deref() == Some("temperature"))
            .unwrap();
        assert_eq!(temp.unit_of_measurement.as_deref(), Some("°F"));
        assert_eq!(temp.state_topic.as_deref(), Some("tele/desk/SENSOR"));
        assert_eq!(
            evaluate_value_template(
                temp.value_template.as_deref().unwrap(),
                r#"{"DS18B20-1":{"Temperature":70.0}}"#
            )
            .unwrap(),
            json!(70.0)
        );
    }
}
