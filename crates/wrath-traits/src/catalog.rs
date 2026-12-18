//! Canonical device fields, control policy and schema projections.
use crate::{thermostat_fields, Bounds, DeviceKind, FieldSpec, FieldType, UiAffordance, Unit};
use serde_json::{json, Map, Value};
pub use wrath_core::schema::Retention;
use wrath_core::{ProfileTrait, SafetyClass, Schema, SchemaName};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraitControl {
    ReadOnly,
    Writable {
        actuates_physical_mechanism: bool,
        safety: SafetyClass,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HapSafetyRequirement {
    StandardWrite,
    TimedWriteRequired,
}

#[derive(Debug, Clone, Copy)]
pub struct TraitSpec {
    pub id: TraitId,
    pub name: &'static str,
    pub version: u16,
    pub retention: Retention,
    pub control: TraitControl,
    pub device_kind: DeviceKind,
    pub ui: UiAffordance,
    pub fields: &'static [FieldSpec],
    pub summary_fields: &'static [&'static str],
    pub description: &'static str,
}

impl ProfileTrait for TraitSpec {
    fn name(&self) -> &'static str {
        self.name
    }

    fn accepts_requests(&self) -> bool {
        matches!(self.control, TraitControl::Writable { .. })
    }

    fn actuates(&self) -> bool {
        matches!(
            self.control,
            TraitControl::Writable {
                actuates_physical_mechanism: true,
                ..
            }
        )
    }
}

impl TraitSpec {
    pub const fn assert_invariants(&self) {
        assert!(self.version > 0 && !self.name.is_empty());
        if let TraitControl::Writable {
            actuates_physical_mechanism,
            safety: SafetyClass::Critical,
        } = self.control
        {
            assert!(
                actuates_physical_mechanism,
                "critical writes must declare physical actuation"
            );
        }
        let mut i = 0;
        while i < self.fields.len() {
            let field = self.fields[i];
            assert!(!field.writable || matches!(self.control, TraitControl::Writable { .. }));
            if let Some(b) = field.bounds() {
                assert!(b.min.is_finite() && b.min <= b.max && b.max.is_finite());
            }
            if let Some(step) = field.step() {
                assert!(step.is_finite() && step > 0.);
            }
            i += 1;
        }
    }

    pub const fn safety(&self) -> SafetyClass {
        match self.control {
            TraitControl::ReadOnly => SafetyClass::Standard,
            TraitControl::Writable { safety, .. } => safety,
        }
    }

    pub const fn hap_write_policy(&self) -> HapSafetyRequirement {
        match self.safety() {
            SafetyClass::Critical => HapSafetyRequirement::TimedWriteRequired,
            SafetyClass::Standard => HapSafetyRequirement::StandardWrite,
        }
    }

    pub fn schema_name(&self) -> SchemaName {
        SchemaName::parse(format!("{}@{}", self.name, self.version)).expect("valid catalog schema")
    }

    pub fn field(&self, canonical: &str) -> Option<&'static FieldSpec> {
        self.fields.iter().find(|f| f.canonical == canonical)
    }

    pub fn read_f64(&self, payload: &Value, canonical: &str) -> Option<f64> {
        self.field(canonical)?.read_f64(payload)
    }

    pub fn read_bool(&self, payload: &Value, canonical: &str) -> Option<bool> {
        self.field(canonical)?
            .read(payload, Value::as_bool)
            .map(|(_, v)| v)
    }

    pub fn read_str<'a>(&self, payload: &'a Value, canonical: &str) -> Option<&'a str> {
        self.field(canonical)?
            .read(payload, Value::as_str)
            .map(|(_, v)| v)
    }

    pub fn to_schema(&self) -> Schema {
        let mut properties = Map::new();
        let mut required = Vec::new();
        for field in self.fields {
            properties.insert(field.canonical.into(), property(field.ty));
            if field.required {
                required.push(field.canonical);
            }
        }
        let mut root = json!({"type":"object","properties":properties});
        if !required.is_empty() {
            root["required"] = json!(required);
        }
        // Wire constraints beyond the portable scalar domains.
        let p = &mut root["properties"];
        match self.id {
            TraitId::Button => p["action"]["maxLength"] = json!(32),
            TraitId::Scene => {
                p["action"] = json!({"const":"activate"});
                root["additionalProperties"] = json!(false);
            }
            TraitId::Identify => {
                p["duration_s"]["default"] = json!(DEFAULT_IDENTIFY_DURATION_S);
                root["additionalProperties"] = json!(false);
            }
            TraitId::MediaPlayer => root = media_schema(p),
            TraitId::Illuminance => p["lux"]["minimum"] = json!(0.0),
            TraitId::Co => {
                for key in ["level", "peak_level"] {
                    p[key]["minimum"] = json!(0.0);
                }
            }
            TraitId::Energy | TraitId::EnergyKwh => {
                p["kwh"]["minimum"] = json!(0.0);
                p["timestamp"]["format"] = json!("date-time");
                if self.id == TraitId::Energy {
                    p["cumulative"]["default"] = json!(true);
                }
            }
            TraitId::Power | TraitId::PowerWatts => {
                p["timestamp"]["format"] = json!("date-time");
                if self.id == TraitId::Power {
                    for key in ["volts", "amps", "voltage"] {
                        p[key]["minimum"] = json!(0.0);
                    }
                }
            }
            TraitId::EnergyPrice => {
                for key in ["start", "end"] {
                    p[key]["format"] = json!("date-time");
                }
                p["currency"]["pattern"] = json!("^[A-Z]{3}$");
            }
            TraitId::EnergyDaily => {
                p["date"]["pattern"] = json!("^[0-9]{4}-[0-9]{2}-[0-9]{2}$");
                for key in ["starts_at", "ends_at", "updated_at"] {
                    p[key]["format"] = json!("date-time");
                }
                p["cadence"]["enum"] = json!(["5m", "15m", "1h", "daily"]);
                for key in [
                    "solar_kwh",
                    "consumption_kwh",
                    "grid_import_kwh",
                    "grid_export_kwh",
                    "self_consumed_kwh",
                    "battery_charge_kwh",
                    "battery_discharge_kwh",
                ] {
                    p[key]["minimum"] = json!(0.0);
                }
            }
            TraitId::EnergyInterval => {
                for key in ["start", "end", "updated_at"] {
                    p[key]["format"] = json!("date-time");
                }
                p["cadence"]["enum"] = json!(["5m", "15m", "1h"]);
                p["kwh"]["minimum"] = json!(0.0);
            }
            TraitId::Lock => p["state"] = json!({"type":["string","integer"]}),
            TraitId::Select => p["options"] = string_array(),
            TraitId::SecuritySystem => {
                for key in ["open_sensors", "bypassed_sensors"] {
                    p[key] = string_array();
                }
                for key in [
                    "exit_deadline_secs",
                    "entry_deadline_secs",
                    "last_changed_at_secs",
                ] {
                    p[key] = json!({"type":["integer","null"]});
                }
                p["changed_by"] = json!({"type":["integer","null"],"minimum":1,"maximum":255});
            }
            TraitId::Switch
            | TraitId::Color
            | TraitId::Brightness
            | TraitId::ColorTemp
            | TraitId::Blind
            | TraitId::Cover
            | TraitId::Valve
            | TraitId::Thermostat
            | TraitId::Fan
            | TraitId::Temperature
            | TraitId::Humidity
            | TraitId::Occupancy
            | TraitId::Motion
            | TraitId::Contact
            | TraitId::Leak
            | TraitId::Smoke
            | TraitId::Battery
            | TraitId::Number
            | TraitId::Availability
            | TraitId::Outlet => {}
        }
        Schema::new(self.schema_name(), root)
            .with_retention(self.retention)
            .with_safety(self.safety())
            .with_description(self.description)
    }
}

fn string_array() -> Value {
    json!({"type":"array","items":{"type":"string"}})
}

fn property(ty: FieldType) -> Value {
    match ty {
        FieldType::Bool => json!({"type":"boolean"}),
        FieldType::Enum(values) => json!({"type":"string","enum":values}),
        FieldType::String => json!({"type":"string"}),
        FieldType::Number {
            bounds,
            step: Some(1.0),
            ..
        } => {
            let mut p = json!({"type":"integer"});
            if let Some(b) = bounds {
                p["minimum"] = json!(b.min as i64);
                p["maximum"] = json!(b.max as i64);
            } else {
                p["minimum"] = json!(0);
            }
            p
        }
        FieldType::Number { bounds, .. } => match bounds {
            Some(b) => json!({"type":"number","minimum":b.min,"maximum":b.max}),
            None => json!({"type":"number"}),
        },
    }
}

pub const MEDIA_TEXT_MAX_CHARS: usize = 256;
pub const DEFAULT_IDENTIFY_DURATION_S: u16 = 10;

fn media_schema(state: &mut Value) -> Value {
    for key in ["title", "artist", "app", "source"] {
        state[key]["maxLength"] = json!(MEDIA_TEXT_MAX_CHARS);
    }
    let action = state
        .as_object_mut()
        .expect("object properties")
        .remove("action");
    let mut command = json!({"action":action,"volume":state["volume"],"source":state["source"]});
    command["volume"]["description"] = json!("Only set_volume accepts this parameter");
    command["source"]["description"] = json!("Only select_source accepts this parameter");
    json!({"type":"object","title":"media_player@1",
    "description":"Normalized media player state facts and control requests",
    "oneOf":[
        {"title":"state","description":"A media_player@1 fact: the normalized state of one player",
         "type":"object","required":["state"],"additionalProperties":false,"properties":state},
        {"title":"command","description":"A media_player@1 request: one action for one player",
         "type":"object","required":["action"],"additionalProperties":false,"properties":command}
    ]})
}

macro_rules! define_traits {
    (
        standard { $($standard:ident => $standard_spec:ident $standard_data:tt),+ $(,)? }
        extended { $($extended:ident => $extended_spec:ident $extended_data:tt),+ $(,)? }
        other { $($other:ident => $other_spec:ident $other_data:tt),+ $(,)? }
    ) => {
        $(define_traits!(@spec $standard, $standard_spec, $standard_data);)+
        $(define_traits!(@spec $extended, $extended_spec, $extended_data);)+
        $(define_traits!(@spec $other, $other_spec, $other_data);)+
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum TraitId { $($standard,)+ $($extended,)+ $($other,)+ }

        impl TraitId {
            pub const fn spec(self) -> &'static TraitSpec {
                match self {
                    $(Self::$standard => &$standard_spec,)+
                    $(Self::$extended => &$extended_spec,)+
                    $(Self::$other => &$other_spec,)+
                }
            }
        }

        pub const ALL_TRAITS: &[&TraitSpec] = &[$(&$standard_spec,)+ $(&$extended_spec,)+ $(&$other_spec,)+];
        pub const STANDARD_PROFILES: &[&TraitSpec] = &[$(&$standard_spec,)+];
        pub const EXTENDED_PROFILES: &[&TraitSpec] = &[$(&$extended_spec,)+];
        pub const PLUGIN_PROFILES: &[&TraitSpec] = &[$(&$standard_spec,)+ $(&$extended_spec,)+];
        const _: () = {
            let mut i = 0;
            while i < ALL_TRAITS.len() {
                ALL_TRAITS[i].assert_invariants();
                i += 1;
            }
        };
    };
    (@spec $id:ident, $spec:ident, {
        $name:literal, $retention:ident, $control:ident, $kind:ident, $ui:ident,
        $description:literal, $summary:expr, $fields:expr
    }) => {
        pub const $spec: TraitSpec = TraitSpec {
            id: TraitId::$id, name: $name, version: 1,
            retention: Retention::$retention, control: $control,
            device_kind: DeviceKind::$kind, ui: UiAffordance::$ui,
            description: $description, summary_fields: $summary, fields: $fields,
        };
    };
}

pub fn lookup(name: &str) -> Option<&'static TraitSpec> {
    let name = if name == "identify" {
        IDENTIFY.name
    } else {
        name
    };
    ALL_TRAITS.iter().copied().find(|spec| spec.name == name)
}

const READ: TraitControl = TraitControl::ReadOnly;
const WRITE: TraitControl = TraitControl::Writable {
    actuates_physical_mechanism: false,
    safety: SafetyClass::Standard,
};
const ACTUATE: TraitControl = TraitControl::Writable {
    actuates_physical_mechanism: true,
    safety: SafetyClass::Standard,
};
const CRITICAL: TraitControl = TraitControl::Writable {
    actuates_physical_mechanism: true,
    safety: SafetyClass::Critical,
};

const fn number(unit: Unit) -> FieldType {
    FieldType::Number {
        unit,
        bounds: None,
        step: None,
    }
}
const fn range(unit: Unit, min: f64, max: f64) -> FieldType {
    bounded(unit, Bounds { min, max })
}
const fn bounded(unit: Unit, bounds: Bounds) -> FieldType {
    FieldType::Number {
        unit,
        bounds: Some(bounds),
        step: None,
    }
}
const fn integer(unit: Unit, min: f64, max: f64) -> FieldType {
    FieldType::Number {
        unit,
        bounds: Some(Bounds { min, max }),
        step: Some(1.),
    }
}
const fn count(unit: Unit) -> FieldType {
    FieldType::Number {
        unit,
        bounds: None,
        step: Some(1.),
    }
}

const FRACTION: FieldType = bounded(Unit::None, crate::UnitFloat::BOUNDS);
const PERCENT: FieldType = bounded(Unit::Percent, crate::Percent::BOUNDS);
const ROLE: FieldType = FieldType::Enum(&[
    "grid_import",
    "grid_export",
    "grid_net",
    "solar",
    "battery_charge",
    "battery_discharge",
    "battery_net",
    "ev_charger",
]);
const RATE: FieldType = range(Unit::None, -1_000_000., 1_000_000.);
const CHANNEL: FieldType = integer(Unit::None, 0., 255.);

use FieldType::{Bool, Enum, String as Text};

define_traits! {
    standard {
        Switch => SWITCH {
            "switch", Retained, WRITE, Switch, Toggle,
            "Normalized binary power/switch state and control",
            &["on"],
            &[
                FieldSpec::new("on", Bool, "On").required().writable(),
            ]
        },
        Brightness => BRIGHTNESS {
            "brightness", Retained, WRITE, Light, Slider,
            "Normalized luminance level in [0.0, 1.0]",
            &["level"],
            &[
                FieldSpec::new("level", FRACTION, "Level").required().writable(),
            ]
        },
        Color => COLOR {
            "color", Retained, WRITE, Light, Slider,
            "Light colour: hue in degrees and saturation from 0.0 to 1.0",
            &["hue", "saturation"],
            &[
                FieldSpec::new("hue", bounded(Unit::None, crate::HueDegrees::BOUNDS), "Hue").writable(),
                FieldSpec::new("saturation", FRACTION, "Saturation").writable(),
                FieldSpec::new("r", CHANNEL, "R").writable(),
                FieldSpec::new("g", CHANNEL, "G").writable(),
                FieldSpec::new("b", CHANNEL, "B").writable(),
                FieldSpec::new("hex", Text, "Hex").writable(),
            ]
        },
        ColorTemp => COLOR_TEMP {
            "color_temp", Retained, WRITE, Light, Slider,
            "Normalized correlated color temperature in Kelvin",
            &["kelvin"],
            &[
                FieldSpec::new("kelvin", integer(Unit::Kelvin, crate::Kelvin::MIN as f64, crate::Kelvin::MAX as f64), "Kelvin").required().writable(),
                FieldSpec::new("mireds", integer(Unit::None, crate::Mireds::MIN as f64, crate::Mireds::MAX as f64), "Mireds").writable(),
            ]
        },
        Fan => FAN {
            "fan", Retained, WRITE, Fan, Slider,
            "Fan on or off, and its speed in percent",
            &["on", "speed"],
            &[
                FieldSpec::new("on", Bool, "On").writable(),
                FieldSpec::new("speed", PERCENT, "Speed").writable(),
            ]
        },
        Blind => BLIND {
            "blind", Retained, ACTUATE, Blind, CoverControl,
            "Window blind position and tilt from 0.0 fully closed to 1.0 fully open",
            &["position", "tilt"],
            &[
                FieldSpec::new("position", FRACTION, "Position").writable(),
                FieldSpec::new("target_position", FRACTION, "Target position").writable(),
                FieldSpec::new("tilt", FRACTION, "Tilt").writable(),
                FieldSpec::new("target_tilt", FRACTION, "Target tilt").writable(),
                FieldSpec::new("vertical_tilt", FRACTION, "Vertical tilt").writable(),
                FieldSpec::new("target_vertical_tilt", FRACTION, "Target vertical tilt").writable(),
                FieldSpec::new("state", Enum(&["open","closed","opening","closing","stopped"]), "State"),
                FieldSpec::new("obstructed", Bool, "Obstructed"),
                FieldSpec::new("hold_position", Bool, "Hold position").writable(),
                FieldSpec::new("action", Enum(&["open","close","stop"]), "Action").writable(),
            ]
        },
        Cover => COVER {
            "cover", Retained, CRITICAL, Cover, CoverControl,
            "Normalized barrier/cover position and actuation (SafetyClass::Critical)",
            &["position", "state"],
            &[
                FieldSpec::new("position", FRACTION, "Position").writable(),
                FieldSpec::new("tilt", FRACTION, "Tilt").writable(),
                FieldSpec::new("state", Text, "State"),
                FieldSpec::new("action", Text, "Action").writable(),
            ]
        },
        Lock => LOCK {
            "lock", Retained, CRITICAL, Lock, LockControl,
            "Physical lock state and actuation (SafetyClass::Critical)",
            &["locked"],
            &[
                FieldSpec::new("locked", Bool, "Locked").required().writable(),
            ]
        },
        Valve => VALVE {
            "valve", Retained, CRITICAL, Valve, ValveControl,
            "Valve or irrigation zone state and control (SafetyClass::Critical)",
            &["active", "in_use"],
            &[
                FieldSpec::new("active", Bool, "Active").aliases(&["on"]).writable(),
                FieldSpec::new("in_use", Bool, "In use"),
                FieldSpec::new("on", Bool, "On").writable(),
                FieldSpec::new("valve_type", Enum(&["irrigation","shower_head","water_faucet","generic"]), "Valve type"),
                FieldSpec::new("kind", Text, "Kind"),
                FieldSpec::new("set_duration_secs", count(Unit::Seconds), "Set duration secs").aliases(&["set_duration"]).writable(),
                FieldSpec::new("remaining_duration_secs", count(Unit::Seconds), "Remaining duration secs").aliases(&["remaining_duration"]),
                FieldSpec::new("set_duration", count(Unit::Seconds), "Set duration").writable(),
                FieldSpec::new("remaining_duration", count(Unit::Seconds), "Remaining duration"),
                FieldSpec::new("program_mode", Enum(&["none","no_program","scheduled","active"]), "Program mode"),
                FieldSpec::new("system_active", Bool, "System active"),
                FieldSpec::new("system_in_use", Bool, "System in use"),
                FieldSpec::new("system_remaining_duration", count(Unit::Seconds), "System remaining duration"),
                FieldSpec::new("program_id", count(Unit::None), "Program id"),
                FieldSpec::new("zone_name", Text, "Zone name"),
                FieldSpec::new("disabled", Bool, "Disabled"),
                FieldSpec::new("master", Bool, "Master"),
            ]
        },
        Thermostat => THERMOSTAT {
            "thermostat", Retained, WRITE, Thermostat, ThermostatDial,
            "Climate mode and Celsius setpoint state and control",
            &["mode", "target_celsius", "current_celsius"],
            thermostat_fields::FIELDS
        },
        SecuritySystem => SECURITY_SYSTEM {
            "security_system", Retained, CRITICAL, Alarm, Readout,
            "Security system arm state and control (SafetyClass::Critical)",
            &["state", "mode"],
            &[
                FieldSpec::new("state", Enum(&["disarmed","armed_home","armed_away","armed_night","triggered","stay_armed","away_armed","night_armed","unknown"]), "State"),
                FieldSpec::new("target_state", Enum(&["disarmed","armed_home","armed_away","armed_night","stay_armed","away_armed","night_armed","unknown"]), "Target state").writable(),
                FieldSpec::new("mode", Enum(&["disarmed","armed_home","armed_away","armed_night","armed_vacation","arming","pending","triggered","panic"]), "Mode").writable(),
                FieldSpec::new("alarm_type", Enum(&["intrusion","panic","smoke","leak","co","arming_failed","none","unknown"]), "Alarm type"),
                FieldSpec::new("sequence", count(Unit::None), "Sequence"),
            ]
        },
        MediaPlayer => MEDIA_PLAYER {
            "media_player", Retained, WRITE, MediaPlayer, Slider,
            "Normalized media player state and control",
            &["state", "volume"],
            &[
                FieldSpec::new("state", Enum(&["playing","paused","idle","off"]), "State"),
                FieldSpec::new("volume", FRACTION, "Volume").writable(),
                FieldSpec::new("muted", Bool, "Muted"),
                FieldSpec::new("title", Text, "Title"),
                FieldSpec::new("artist", Text, "Artist"),
                FieldSpec::new("app", Text, "App"),
                FieldSpec::new("source", Text, "Source").writable(),
                FieldSpec::new("action", Enum(&["play","pause","stop","next","previous","set_volume","mute","unmute","select_source"]), "Action").writable(),
            ]
        },
        Temperature => TEMPERATURE {
            "temperature", Retained, READ, Sensor, Readout,
            "Normalized temperature reading in degrees Celsius",
            &["celsius"],
            &[
                FieldSpec::new("celsius", number(Unit::Celsius), "Celsius").required(),
                FieldSpec::new("raw_value", number(Unit::None), "Raw value"),
                FieldSpec::new("unit", Text, "Unit"),
            ]
        },
        Humidity => HUMIDITY {
            "humidity", Retained, READ, Sensor, Readout,
            "Relative humidity reading in percent",
            &["percent"],
            &[
                FieldSpec::new("percent", PERCENT, "Percent").required(),
            ]
        },
        Occupancy => OCCUPANCY {
            "occupancy", Retained, READ, Sensor, Readout,
            "Normalized area occupancy or presence detection reading",
            &["occupied"],
            &[
                FieldSpec::new("occupied", Bool, "Occupied").required(),
            ]
        },
        Motion => MOTION {
            "motion", Retained, READ, Sensor, Readout,
            "Motion, occupancy, or presence detection reading",
            &["detected"],
            &[
                FieldSpec::new("detected", Bool, "Detected").required(),
            ]
        },
        Contact => CONTACT {
            "contact", Retained, READ, Sensor, Readout,
            "Door or window contact state",
            &["open"],
            &[
                FieldSpec::new("open", Bool, "Open").aliases(&["contact"]).required(),
                FieldSpec::new("contact", Bool, "Contact"),
            ]
        },
        Illuminance => ILLUMINANCE {
            "illuminance", Retained, READ, Sensor, Readout,
            "Illuminance reading in lux",
            &["lux"],
            &[
                FieldSpec::new("lux", number(Unit::Lux), "Lux").required(),
            ]
        },
        Leak => LEAK {
            "leak", Retained, READ, Sensor, Readout,
            "Water or gas leak detection reading",
            &["detected"],
            &[
                FieldSpec::new("detected", Bool, "Detected").required(),
            ]
        },
        Smoke => SMOKE {
            "smoke", Retained, READ, Sensor, Readout,
            "Smoke detection reading",
            &["detected"],
            &[
                FieldSpec::new("detected", Bool, "Detected").required(),
            ]
        },
        Co => CO {
            "co", Retained, READ, Sensor, Readout,
            "Carbon monoxide detection, with the concentration when measured",
            &["detected", "level"],
            &[
                FieldSpec::new("detected", Bool, "Detected"),
                FieldSpec::new("level", number(Unit::None), "Level"),
                FieldSpec::new("peak_level", number(Unit::None), "Peak level"),
            ]
        },
        Power => POWER {
            "power", Retained, READ, Energy, Readout,
            "Instantaneous electrical power in watts, with an optional energy role",
            &["watts"],
            &[
                FieldSpec::new("watts", number(Unit::Watts), "Watts").required(),
                FieldSpec::new("role", ROLE, "Role"),
                FieldSpec::new("volts", number(Unit::Volts), "Volts").aliases(&["voltage"]),
                FieldSpec::new("amps", number(Unit::None), "Amps"),
                FieldSpec::new("voltage", number(Unit::Volts), "Voltage"),
                FieldSpec::new("load_pct", PERCENT, "Load pct"),
                FieldSpec::new("timestamp", Text, "Timestamp"),
            ]
        },
        Energy => ENERGY {
            "energy", Retained, READ, Energy, Readout,
            "Metered energy in kilowatt-hours, read as a monotonic counter or as a delta",
            &["kwh"],
            &[
                FieldSpec::new("kwh", number(Unit::KilowattHours), "Kwh").required(),
                FieldSpec::new("cumulative", Bool, "Cumulative"),
                FieldSpec::new("role", ROLE, "Role"),
                FieldSpec::new("timestamp", Text, "Timestamp"),
            ]
        },
        EnergyPrice => ENERGY_PRICE {
            "energy_price", Retained, READ, Energy, Readout,
            "Import and export prices per kWh from start inclusive to end exclusive",
            &["currency", "import_price_per_kwh", "export_price_per_kwh"],
            &[
                FieldSpec::new("start", Text, "Start").required(),
                FieldSpec::new("end", Text, "End").required(),
                FieldSpec::new("currency", Text, "Currency").required(),
                FieldSpec::new("import_price_per_kwh", RATE, "Import price per kwh").required(),
                FieldSpec::new("export_price_per_kwh", RATE, "Export price per kwh").required(),
            ]
        },
        EnergyDaily => ENERGY_DAILY {
            "energy_daily", Retained, READ, Energy, Readout,
            "Provider-reported energy totals for one home-local calendar day (replaces, never adds)",
            &["date", "solar_kwh", "consumption_kwh", "grid_import_kwh", "grid_export_kwh"],
            &[
                FieldSpec::new("date", Text, "Date").required(),
                FieldSpec::new("timezone", Text, "Timezone").required(),
                FieldSpec::new("starts_at", Text, "Starts at").required(),
                FieldSpec::new("ends_at", Text, "Ends at").required(),
                FieldSpec::new("source", Text, "Source").required(),
                FieldSpec::new("cadence", Text, "Cadence").required(),
                FieldSpec::new("complete", Bool, "Complete").required(),
                FieldSpec::new("updated_at", Text, "Updated at").required(),
                FieldSpec::new("solar_kwh", number(Unit::KilowattHours), "Solar"),
                FieldSpec::new("consumption_kwh", number(Unit::KilowattHours), "Consumption"),
                FieldSpec::new("grid_import_kwh", number(Unit::KilowattHours), "Grid import"),
                FieldSpec::new("grid_export_kwh", number(Unit::KilowattHours), "Grid export"),
                FieldSpec::new("self_consumed_kwh", number(Unit::KilowattHours), "Self consumed"),
                FieldSpec::new("battery_charge_kwh", number(Unit::KilowattHours), "Battery charge"),
                FieldSpec::new("battery_discharge_kwh", number(Unit::KilowattHours), "Battery discharge"),
            ]
        },
        EnergyInterval => ENERGY_INTERVAL {
            "energy_interval", Retained, READ, Energy, Readout,
            "Unsigned energy total over one fixed provider reporting interval",
            &["role", "kwh", "start", "end"],
            &[
                FieldSpec::new("role", ROLE, "Role").required(),
                FieldSpec::new("kwh", number(Unit::KilowattHours), "Energy").required(),
                FieldSpec::new("start", Text, "Start").required(),
                FieldSpec::new("end", Text, "End").required(),
                FieldSpec::new("cadence", Text, "Cadence").required(),
                FieldSpec::new("source", Text, "Source").required(),
                FieldSpec::new("complete", Bool, "Complete").required(),
                FieldSpec::new("updated_at", Text, "Updated at"),
            ]
        },
        Battery => BATTERY {
            "battery", Retained, READ, Sensor, Readout,
            "Battery charge in percent, with its low, charging and power state when known",
            &["level", "low"],
            &[
                FieldSpec::new("level", PERCENT, "Level").aliases(&["percent"]),
                FieldSpec::new("percent", PERCENT, "Percent"),
                FieldSpec::new("low", Bool, "Low"),
                FieldSpec::new("charging", Bool, "Charging"),
                FieldSpec::new("replace", Bool, "Replace"),
                FieldSpec::new("runtime_secs", count(Unit::Seconds), "Runtime secs"),
                FieldSpec::new("watts", number(Unit::Watts), "Watts"),
            ]
        },
    }
    extended {
        Number => NUMBER {
            "number", Retained, WRITE, Other, Slider,
            "Numeric device setting, clamped to its min, max and step",
            &["value"],
            &[
                FieldSpec::new("value", number(Unit::None), "Value").required().writable(),
                FieldSpec::new("min", number(Unit::None), "Min"),
                FieldSpec::new("max", number(Unit::None), "Max"),
                FieldSpec::new("step", number(Unit::None), "Step"),
                FieldSpec::new("unit", Text, "Unit"),
                FieldSpec::new("device_class", Text, "Device class"),
            ]
        },
        Select => SELECT {
            "select", Retained, WRITE, Other, Readout,
            "One option chosen from the device's advertised list",
            &["option"],
            &[
                FieldSpec::new("option", Text, "Option").required().writable(),
            ]
        },
        Button => BUTTON {
            "button", Transient, READ, Button, StatelessButton,
            "A button press: what kind of press, and which button",
            &["action"],
            &[
                FieldSpec::new("action", Text, "Action").required(),
                FieldSpec::new("button", integer(Unit::None,1.,255.), "Button"),
            ]
        },
    }
    other {
        Scene => SCENE {
            "scene", Retained, WRITE, Other, StatelessButton,
            "Scene activity. Recall with {}, active: true or action: activate.",
            &["active"],
            &[
                FieldSpec::new("active", Bool, "Active"),
                FieldSpec::new("group", Text, "Group"),
                FieldSpec::new("action", Enum(&["activate"]), "Action").writable(),
            ]
        },
        Availability => AVAILABILITY {
            "availability", Retained, READ, Other, Readout,
            "Whether a device or source is answering (up, down, stale)",
            &["status"],
            &[
                FieldSpec::new("status", Enum(&["up","down","stale"]), "Status").required(),
            ]
        },
        Identify => IDENTIFY {
            "identify.request", Transient, WRITE, Other, StatelessButton,
            "Ask a physical device to blink, flash or beep so a person can locate it",
            &["duration_s"],
            &[
                FieldSpec::new("duration_s", integer(Unit::Seconds,1.,60.), "Duration s").writable(),
            ]
        },
        Outlet => OUTLET {
            "outlet", Retained, WRITE, Outlet, Toggle,
            "Switchable outlet state and control, with load detection when known",
            &["on", "in_use"],
            &[
                FieldSpec::new("on", Bool, "On").writable(),
                FieldSpec::new("in_use", Bool, "In use"),
            ]
        },
        EnergyKwh => ENERGY_KWH {
            "energy.kwh", Retained, READ, Energy, Readout,
            "Cumulative energy counter in kilowatt-hours; a drop means the counter was reset",
            &["kwh"],
            &[
                FieldSpec::new("kwh", number(Unit::KilowattHours), "Kwh").required(),
                FieldSpec::new("timestamp", Text, "Timestamp"),
            ]
        },
        PowerWatts => POWER_WATTS {
            "power.watts", Retained, READ, Energy, Readout,
            "Instantaneous active power in watts",
            &["watts"],
            &[
                FieldSpec::new("watts", number(Unit::Watts), "Watts").required(),
                FieldSpec::new("timestamp", Text, "Timestamp"),
            ]
        },
    }
}

/// Profile compatibility for the host's deduplication and validation APIs.
const fn stateless_profiles<const N: usize>() -> [&'static str; N] {
    let mut names = [""; N];
    let mut i = 0;
    let mut count = 0;
    while i < PLUGIN_PROFILES.len() {
        let spec = PLUGIN_PROFILES[i];
        if matches!(spec.retention, Retention::Transient) {
            names[count] = spec.name;
            count += 1;
        }
        i += 1;
    }
    assert!(count == N);
    names
}
pub const STATELESS_PROFILES: &[&str] = &stateless_profiles::<
    {
        let mut count = 0;
        let mut i = 0;
        while i < PLUGIN_PROFILES.len() {
            if matches!(PLUGIN_PROFILES[i].retention, Retention::Transient) {
                count += 1;
            }
            i += 1;
        }
        count
    },
>();
