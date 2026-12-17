use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What kind of device a Thing is, derived from the schemas it emits and accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Light,
    Switch,
    Outlet,
    Lock,
    Cover,
    GarageDoor,
    Thermostat,
    Fan,
    Sensor,
    MediaPlayer,
    Camera,
    Vacuum,
    Valve,
    Alarm,
    Printer,
    Other,
    Blind,
    Irrigation,
    Button,
    Energy,
}

/// Whether a switch controls a non-dimming fixture. Equipment names in either
/// the display name or the path take precedence over lighting terms.
pub fn is_lighting_switch(name: &str, path: &str) -> bool {
    let mut fixture = false;
    for text in [name, path] {
        let text = text.to_ascii_lowercase();
        let mut previous = "";
        for word in text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()) {
            match word {
                "outlet" | "plug" | "fan" | "pump" | "heater" | "coffee" | "kettle" | "charger"
                | "tv" | "speaker" | "disposal" | "garbage" => return false,
                "only" if previous == "switch" => return false,
                "light" | "lights" | "lighting" | "lamp" | "lamps" | "chandelier" | "sconce"
                | "overheads" | "overhead" | "pendant" | "lantern" | "floodlight" | "spotlight"
                | "downlight" | "uplight" | "backlight" => fixture = true,
                "cabinet" if previous == "under" => fixture = true,
                _ => {}
            }
            previous = word;
        }
    }
    fixture
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiAffordance {
    Toggle,
    Slider,
    ThermostatDial,
    LockControl,
    CoverControl,
    ValveControl,
    Readout,
    StatelessButton,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    None,
    Celsius,
    Percent,
    Watts,
    WattHours,
    KilowattHours,
    Lux,
    Volts,
    Kelvin,
    Seconds,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bounds {
    pub min: f64,
    pub max: f64,
}

impl Bounds {
    pub fn clamp(self, value: f64) -> f64 {
        value.clamp(self.min, self.max)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FieldType {
    Bool,
    Enum(&'static [&'static str]),
    Number {
        unit: Unit,
        bounds: Option<Bounds>,
        step: Option<f64>,
    },
    String,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FieldSpec {
    pub canonical: &'static str,
    pub aliases: &'static [&'static str],
    pub ty: FieldType,
    pub required: bool,
    pub writable: bool,
    pub description: &'static str,
}

impl FieldSpec {
    pub const fn new(canonical: &'static str, ty: FieldType, description: &'static str) -> Self {
        Self {
            canonical,
            aliases: &[],
            ty,
            required: false,
            writable: false,
            description,
        }
    }

    pub const fn required(mut self) -> Self {
        self.required = true;
        self
    }

    pub const fn writable(mut self) -> Self {
        self.writable = true;
        self
    }

    pub const fn aliases(mut self, names: &'static [&'static str]) -> Self {
        self.aliases = names;
        self
    }

    pub const fn bounds(self) -> Option<Bounds> {
        match self.ty {
            FieldType::Number { bounds, .. } => bounds,
            _ => None,
        }
    }

    pub const fn step(self) -> Option<f64> {
        match self.ty {
            FieldType::Number { step, .. } => step,
            _ => None,
        }
    }

    /// Keep the observed key for projections which must report the original payload.
    pub fn read<'a, T>(
        &self,
        payload: &'a Value,
        parse: impl Fn(&'a Value) -> Option<T>,
    ) -> Option<(&'static str, T)> {
        std::iter::once(self.canonical)
            .chain(self.aliases.iter().copied())
            .find_map(|key| Some((key, parse(payload.get(key)?)?)))
    }

    pub fn read_f64(self, payload: &Value) -> Option<f64> {
        self.read(payload, Value::as_f64).map(|(_, v)| v)
    }
}

pub mod thermostat_fields {
    use super::*;

    pub const MODE: &str = "mode";
    pub const TARGET_MODE: &str = "target_mode";
    pub const TARGET_C: &str = "target_celsius";
    pub const HEAT_SETPOINT_C: &str = "heat_setpoint_celsius";
    pub const COOL_SETPOINT_C: &str = "cool_setpoint_celsius";
    pub const CURRENT_C: &str = "current_celsius";
    pub const DISPLAY_UNITS: &str = "display_units";
    pub const ECO: &str = "eco";
    pub const FAN_TIMER_SECONDS: &str = "fan_timer_seconds";
    pub const FAN_TIMER_ALIAS: &str = "fan_timer";
    pub const HVAC_ACTION: &str = "hvac_action";

    // Adapters report their own setpoints. Ranges and increments belong to the
    // device policy or the control surface, not to the shared wire format.
    const CELSIUS: FieldType = FieldType::Number {
        unit: Unit::Celsius,
        bounds: None,
        step: None,
    };
    pub const TARGET: FieldSpec = FieldSpec::new(TARGET_C, CELSIUS, "Single setpoint")
        .aliases(&["target_temp"])
        .writable();
    pub const CURRENT: FieldSpec = FieldSpec::new(CURRENT_C, CELSIUS, "Measured temperature")
        .aliases(&["current_temp", "celsius"]);
    pub const HEAT: FieldSpec = FieldSpec::new(HEAT_SETPOINT_C, CELSIUS, "Heating setpoint")
        .aliases(&[
            "heat_celsius",
            "heating_threshold_celsius",
            "heating_threshold",
        ])
        .writable();
    pub const COOL: FieldSpec = FieldSpec::new(COOL_SETPOINT_C, CELSIUS, "Cooling setpoint")
        .aliases(&[
            "cool_celsius",
            "cooling_threshold_celsius",
            "cooling_threshold",
        ])
        .writable();
    pub const FIELDS: &[FieldSpec] = &[
        FieldSpec::new(MODE, FieldType::String, "Operating mode")
            .aliases(&[TARGET_MODE])
            .writable(),
        TARGET,
        HEAT,
        COOL,
        CURRENT,
        FieldSpec::new(HVAC_ACTION, FieldType::String, "Active stage"),
        FieldSpec::new(
            DISPLAY_UNITS,
            FieldType::Enum(&["celsius", "fahrenheit"]),
            "Display units",
        )
        .writable(),
        FieldSpec::new(ECO, FieldType::Bool, "Eco mode").writable(),
        FieldSpec::new(
            FAN_TIMER_SECONDS,
            FieldType::Number {
                unit: Unit::Seconds,
                bounds: None,
                step: Some(1.),
            },
            "Fan timer",
        )
        .aliases(&[FAN_TIMER_ALIAS])
        .writable(),
    ];

    /// Write back the pair spoken by the device. A new range on a single-setpoint
    /// device uses the original heat/cool convention.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum RangeKeys {
        Canonical,
        #[default]
        HeatCool,
        Thresholds,
        Legacy,
    }

    impl RangeKeys {
        pub fn keys(self) -> (&'static str, &'static str) {
            match self {
                Self::Canonical => (HEAT.canonical, COOL.canonical),
                Self::HeatCool => (HEAT.aliases[0], COOL.aliases[0]),
                Self::Thresholds => (HEAT.aliases[1], COOL.aliases[1]),
                Self::Legacy => (HEAT.aliases[2], COOL.aliases[2]),
            }
        }

        pub fn reported(payload: &Value) -> Option<Self> {
            [
                Self::Canonical,
                Self::HeatCool,
                Self::Thresholds,
                Self::Legacy,
            ]
            .into_iter()
            .find(|pair| {
                let (h, c) = pair.keys();
                payload.get(h).is_some_and(Value::is_number)
                    && payload.get(c).is_some_and(Value::is_number)
            })
        }
    }
}
