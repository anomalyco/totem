//! What the app may add, and the forms it takes: the pure half of app-managed integrations.
//!
//! `config.rs` derives no schema, so every addable integration has a hand-written entry
//! here. An entry names its app-facing fields, the steps a person takes, and how its
//! values become the exact TOML section a person would write in totem.toml. Keeping the
//! forms hand-written also keeps internal settings (owned prefixes, CIDR lists, client
//! ids) out of the app: they are fixed here or derived from the address.
//!
//! Nothing here touches the disk, the vault or the network, so every rule is unit tested:
//!
//! - [`spec`] / [`catalog_ids`]: the catalog itself.
//! - [`validate_values`]: field checks, including the home-network rule for addresses.
//! - [`build_section`]: values and saved-secret handles to a TOML section.
//! - [`values_from_config`]: the reverse, for the settings screen (never a secret).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::Value;
use totem_adapter_setup::SetupFlowKind;
use totem_protocol::{
    AddMethod, CatalogStep, FieldKind, FieldValues, FormField, IntegrationConnection,
    SelectOption,
};
use zeroize::Zeroizing;

use crate::config::DaemonConfig;

/// Message for an address that is not on the home network.
pub const HOST_NOT_LOCAL_MESSAGE: &str =
    "Enter an address on your home network, like 192.168.1.20.";

/// Shown for an integration a hub in watch-only mode cannot add.
pub const WATCH_ONLY_MESSAGE: &str =
    "This hub is set to watch only, so it can't add integrations that control devices.";

/// Shown for Google Nest, which needs a sign-in the app cannot do.
pub const NEEDS_CLOUD_SIGN_IN_MESSAGE: &str = "Google Nest needs a sign-in with your Google account, which the app can't do. You can set it up in the hub's totem.toml file; the Google Nest guide shows how.";

/// Shown for every other integration that is set up only in totem.toml.
pub const CONFIG_FILE_MESSAGE: &str =
    "This integration is set up in the hub's totem.toml file. Its guide shows how.";

/// Shown in place of settings for an integration written in totem.toml.
pub const MANAGED_BY_CONFIG_FILE_MESSAGE: &str =
    "Set up in the hub's totem.toml file. Change it there, then restart the hub.";

/// Default Apple Home bridge address when it is added from the app.
pub const APPLE_HOME_BIND_ADDR: &str = "0.0.0.0:51826";

/// How an addable integration gets its settings and secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// Values map straight onto the section; secrets are sealed by the hub.
    Generic,
    /// Values run through a guided setup flow, which checks them and seals the secrets.
    Flow(SetupFlowKind),
    /// Philips Hue: an address, then the bridge's link button.
    HueLink,
    /// The Apple Home bridge: no form; the code is shown after it is turned on.
    AppleHome,
    /// Only through totem.toml.
    ConfigFile,
}

/// One app-facing field.
#[derive(Debug, Clone, Copy)]
pub struct FieldSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub kind: FieldKind,
    pub required: bool,
    pub help: &'static str,
    /// Prefill for numbers.
    pub default_number: Option<f64>,
    /// Prefill for toggles.
    pub default_toggle: Option<bool>,
    /// Allowed range for numbers.
    pub range: Option<(f64, f64)>,
    /// Addresses that must be an IP address, not a name.
    pub ip_only: bool,
    /// `(value, label)` pairs for a select.
    pub options: &'static [(&'static str, &'static str)],
}

impl FieldSpec {
    const fn base(key: &'static str, label: &'static str, kind: FieldKind, help: &'static str) -> Self {
        Self {
            key,
            label,
            kind,
            required: false,
            help,
            default_number: None,
            default_toggle: None,
            range: None,
            ip_only: false,
            options: &[],
        }
    }

    const fn required(mut self) -> Self {
        self.required = true;
        self
    }

    const fn number(mut self, default: Option<f64>, min: f64, max: f64) -> Self {
        self.default_number = default;
        self.range = Some((min, max));
        self
    }

    /// The wire form shown in the catalog.
    pub fn form_field(&self) -> FormField {
        let default = match self.kind {
            FieldKind::Number => self.default_number.map(number_value),
            FieldKind::Toggle => self.default_toggle.map(Value::Bool),
            FieldKind::Select => self.options.first().map(|(value, _)| Value::from(*value)),
            _ => None,
        };
        FormField {
            key: self.key.to_string(),
            label: self.label.to_string(),
            kind: self.kind,
            required: self.required,
            help: self.help.to_string(),
            default,
            options: (self.kind == FieldKind::Select).then(|| {
                self.options
                    .iter()
                    .map(|(value, label)| SelectOption {
                        value: (*value).to_string(),
                        label: (*label).to_string(),
                    })
                    .collect()
            }),
        }
    }
}

fn number_value(number: f64) -> Value {
    if number.fract() == 0.0 && number.abs() < 1e15 {
        Value::from(number as i64)
    } else {
        serde_json::Number::from_f64(number).map_or(Value::Null, Value::Number)
    }
}

/// One step of a pairing.
#[derive(Debug, Clone, Copy)]
pub struct StepSpec {
    pub id: &'static str,
    pub title: &'static str,
    pub message: &'static str,
    pub physical: bool,
}

impl StepSpec {
    /// The wire form shown in the catalog.
    pub fn catalog_step(&self) -> CatalogStep {
        CatalogStep {
            id: self.id.to_string(),
            title: self.title.to_string(),
            message: self.message.to_string(),
            physical: self.physical,
        }
    }
}

/// Everything the catalog knows about one integration.
#[derive(Debug, Clone)]
pub struct Spec {
    pub id: &'static str,
    pub category: &'static str,
    pub summary: &'static str,
    pub connection: IntegrationConnection,
    pub engine: Engine,
    pub fields: &'static [FieldSpec],
    pub steps: &'static [StepSpec],
    /// `true` when it can change something in the house (refused in watch-only mode).
    pub controls_devices: bool,
}

impl Spec {
    /// How the app adds it.
    pub fn add_method(&self) -> AddMethod {
        match self.engine {
            Engine::Generic | Engine::Flow(_) | Engine::AppleHome => AddMethod::Form,
            Engine::HueLink => AddMethod::Pairing,
            Engine::ConfigFile => AddMethod::ConfigFile,
        }
    }

    /// Whether the app can add it at all (on a hub that allows it).
    pub fn addable(&self) -> bool {
        self.engine != Engine::ConfigFile
    }

    /// The field with `key`.
    pub fn field(&self, key: &str) -> Option<&'static FieldSpec> {
        self.fields.iter().find(|field| field.key == key)
    }

    /// Why the app cannot add it, when it cannot.
    pub fn config_file_reason(&self) -> &'static str {
        if self.connection == IntegrationConnection::Cloud && self.id == "nest" {
            NEEDS_CLOUD_SIGN_IN_MESSAGE
        } else {
            CONFIG_FILE_MESSAGE
        }
    }
}

const fn text(key: &'static str, label: &'static str, help: &'static str) -> FieldSpec {
    FieldSpec::base(key, label, FieldKind::Text, help)
}

const fn secret(key: &'static str, label: &'static str, help: &'static str) -> FieldSpec {
    FieldSpec::base(key, label, FieldKind::Secret, help)
}

const fn host(label: &'static str, help: &'static str) -> FieldSpec {
    FieldSpec::base("host", label, FieldKind::Host, help).required()
}

const fn port(default: f64, help: &'static str) -> FieldSpec {
    FieldSpec::base("port", "Port", FieldKind::Number, help).number(Some(default), 1.0, 65535.0)
}

const LATITUDE: FieldSpec = FieldSpec::base(
    "latitude",
    "Latitude",
    FieldKind::Number,
    "Where your home is, for example 52.37. Your phone's map app shows it.",
)
.required()
.number(None, -90.0, 90.0);

const LONGITUDE: FieldSpec = FieldSpec::base(
    "longitude",
    "Longitude",
    FieldKind::Number,
    "Where your home is, for example 4.9.",
)
.required()
.number(None, -180.0, 180.0);

const LOCATION_FIELDS: &[FieldSpec] = &[LATITUDE, LONGITUDE];

const ZWAVE_FIELDS: &[FieldSpec] = &[
    host(
        "Z-Wave JS address",
        "The computer running Z-Wave JS, for example 192.168.1.30.",
    ),
    port(3000.0, "The Z-Wave JS server port. It is usually 3000."),
];

const ZIGBEE_FIELDS: &[FieldSpec] = &[
    host(
        "MQTT broker address",
        "The computer running the MQTT broker that Zigbee2MQTT uses.",
    ),
    port(1883.0, "The broker port. It is usually 1883."),
    text("username", "User name", "Leave empty if the broker has no sign-in."),
    secret(
        "password",
        "Password",
        "Saved in the hub's vault. Leave empty if the broker has no sign-in.",
    ),
];

const HA_FIELDS: &[FieldSpec] = &[
    host(
        "Home Assistant address",
        "The computer running Home Assistant, for example 192.168.1.40.",
    ),
    port(8123.0, "It is usually 8123."),
    secret(
        "token",
        "Access token",
        "Create a long-lived access token on your Home Assistant profile page, then paste it here.",
    )
    .required(),
    FieldSpec {
        default_toggle: Some(true),
        ..FieldSpec::base(
            "watch_only",
            "Watch only",
            FieldKind::Toggle,
            "Show its devices here without controlling them.",
        )
    },
];

const ESPHOME_FIELDS: &[FieldSpec] = &[
    host("Device address", "The device's address, for example 192.168.1.50."),
    port(6053.0, "It is usually 6053."),
    secret(
        "encryption_key",
        "Encryption key",
        "The device's API encryption key, if it has one. Saved in the hub's vault.",
    ),
];

const MQTT_FIELDS: &[FieldSpec] = &[
    host("Broker address", "The computer running your MQTT broker."),
    port(1883.0, "It is usually 1883."),
    text("username", "User name", "Leave empty if the broker has no sign-in."),
    secret(
        "password",
        "Password",
        "Saved in the hub's vault. Leave empty if the broker has no sign-in.",
    ),
];

const MATTER_FIELDS: &[FieldSpec] = &[
    host("Matter server address", "The computer running the Matter server."),
    port(5580.0, "It is usually 5580."),
];

const HUE_FIELDS: &[FieldSpec] = &[host(
    "Bridge address",
    "Shown in the Hue app under Settings, Bridges.",
)];

const HOMEKIT_CONTROLLER_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        ip_only: true,
        ..host("Accessory address", "The accessory's address, for example 192.168.1.60.")
    },
    FieldSpec::base(
        "port",
        "Port",
        FieldKind::Number,
        "The accessory's port. The hub fills it in when it finds the accessory.",
    )
    .required()
    .number(None, 1.0, 65535.0),
    secret(
        "setup_code",
        "Setup code",
        "The 8-digit code on the accessory or its box. Saved in the hub's vault.",
    )
    .required(),
];

const HUE_STEPS: &[StepSpec] = &[StepSpec {
    id: "press_link_button",
    title: "Press the link button",
    message: "Press the round button on top of the bridge, then select Continue.",
    physical: true,
}];

const APPLE_HOME_STEPS: &[StepSpec] = &[StepSpec {
    id: "scan_code",
    title: "Add the hub in the Home app",
    message: "In the Home app, tap Add Accessory, then scan the code or type the numbers.",
    physical: false,
}];

/// Every integration id the catalog lists, in display order.
///
/// The hub's own parts (`discovery`, `setup`, `config`, `backup`, `diagnostics`,
/// `helpers`, `health`) are not integrations a person adds, so they are not listed.
pub fn catalog_ids() -> impl Iterator<Item = &'static str> {
    crate::integrations::INTEGRATION_IDS
        .iter()
        .copied()
        .filter(|id| spec(id).is_some())
}

/// Ids the app can add, change and remove.
pub fn addable_ids() -> impl Iterator<Item = &'static str> {
    catalog_ids().filter(|id| spec(id).is_some_and(|spec| spec.addable()))
}

/// The catalog entry for `id`, or `None` for hub parts and unknown ids.
pub fn spec(id: &str) -> Option<Spec> {
    let (static_id, category, summary) = describe(id)?;
    let mut spec = Spec {
        id: static_id,
        category,
        summary,
        connection: if matches!(id, "nest" | "aladdin") {
            IntegrationConnection::Cloud
        } else {
            IntegrationConnection::Local
        },
        engine: Engine::ConfigFile,
        fields: &[],
        steps: &[],
        controls_devices: !matches!(
            id,
            "sun"
                | "weather"
                | "http"
                | "presence"
                | "energy"
                | "notify"
                | "calendar"
                | "unifi"
                | "ble"
                | "frigate"
                | "solar"
                | "ups"
                | "powercalc"
                | "room_presence"
                | "ha_bridge"
        ),
    };
    let (engine, fields, steps): (Engine, &'static [FieldSpec], &'static [StepSpec]) = match id {
        "weather" | "sun" => (Engine::Generic, LOCATION_FIELDS, &[]),
        "zwave" => (Engine::Generic, ZWAVE_FIELDS, &[]),
        "zigbee" => (Engine::Generic, ZIGBEE_FIELDS, &[]),
        "lifx" => (Engine::Generic, &[], &[]),
        "ha_bridge" => (Engine::Flow(SetupFlowKind::HomeAssistantMirror), HA_FIELDS, &[]),
        "esphome" => (Engine::Flow(SetupFlowKind::EsphomeNode), ESPHOME_FIELDS, &[]),
        "mqtt" => (Engine::Flow(SetupFlowKind::MqttBroker), MQTT_FIELDS, &[]),
        "matter" => (Engine::Flow(SetupFlowKind::MatterSidecar), MATTER_FIELDS, &[]),
        "homekit_controller" => (
            Engine::Flow(SetupFlowKind::HomeKitController),
            HOMEKIT_CONTROLLER_FIELDS,
            &[],
        ),
        "hue" => (Engine::HueLink, HUE_FIELDS, HUE_STEPS),
        "homekit" => (Engine::AppleHome, &[], APPLE_HOME_STEPS),
        _ => (Engine::ConfigFile, &[], &[]),
    };
    spec.engine = engine;
    spec.fields = fields;
    spec.steps = steps;
    Some(spec)
}

/// `(static id, category, summary)` for every listed id.
fn describe(id: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let entry: (&'static str, &'static str, &'static str) = match id {
        "sun" => ("sun", "other", "Sunrise and sunset times for your home, for routines."),
        "weather" => ("weather", "sensors", "The forecast and current weather for your home."),
        "ha_bridge" => ("ha_bridge", "hubs", "Devices from a Home Assistant server on your network."),
        "hue" => ("hue", "lights", "Lights and sensors on a Hue bridge."),
        "lutron" => ("lutron", "lights", "Dimmers, switches and shades on a Lutron Caseta bridge."),
        "insteon" => ("insteon", "lights", "Insteon devices through a modem plugged into the hub."),
        "homekit" => ("homekit", "hubs", "Show this hub's devices in the Apple Home app."),
        "homekit_controller" => ("homekit_controller", "hubs", "A HomeKit accessory on your network, added to this hub."),
        "http" => ("http", "other", "Read data from web addresses and accept webhooks."),
        "mqtt" => ("mqtt", "hubs", "Devices that report through an MQTT broker."),
        "esphome" => ("esphome", "sensors", "A device running ESPHome."),
        "zwave" => ("zwave", "hubs", "Z-Wave devices through a Z-Wave JS server."),
        "matter" => ("matter", "hubs", "Matter devices through a Matter server."),
        "aladdin" => ("aladdin", "security", "Garage doors with Genie Aladdin Connect."),
        "notify" => ("notify", "other", "Send notifications to your phone."),
        "presence" => ("presence", "sensors", "Who is home, from phones and webhooks."),
        "energy" => ("energy", "energy", "Energy use and prices."),
        "shelly" => ("shelly", "lights", "Shelly switches, plugs and meters."),
        "media" => ("media", "media", "Media players with a web control page."),
        "calendar" => ("calendar", "other", "Events from a calendar feed."),
        "camera" => ("camera", "security", "Cameras that support ONVIF."),
        "voice" => ("voice", "other", "Talk to the hub through a voice satellite."),
        "zigbee" => ("zigbee", "hubs", "Zigbee devices through Zigbee2MQTT."),
        "sonos" => ("sonos", "media", "Sonos speakers."),
        "tplink" => ("tplink", "lights", "TP-Link Kasa and Tapo plugs, switches and bulbs."),
        "wled" => ("wled", "lights", "Light strips running WLED."),
        "lifx" => ("lifx", "lights", "LIFX lights on your network. They are found on their own."),
        "appletv" => ("appletv", "media", "Apple TV."),
        "cast" => ("cast", "media", "Google Cast speakers and screens."),
        "unifi" => ("unifi", "security", "UniFi network and camera status."),
        "ble" => ("ble", "sensors", "Bluetooth temperature and humidity sensors."),
        "tv" => ("tv", "media", "Smart TVs from LG, Samsung, Sony and Roku."),
        "tuya" => ("tuya", "lights", "Tuya plugs, switches and lights on your network."),
        "frigate" => ("frigate", "security", "Motion and person alerts from Frigate."),
        "solar" => ("solar", "energy", "Solar inverters and smart meters."),
        "ev" => ("ev", "energy", "EV chargers."),
        "irrigation" => ("irrigation", "other", "Garden watering with OpenSprinkler."),
        "vacuum" => ("vacuum", "other", "Robot vacuums running Valetudo."),
        "ups" => ("ups", "energy", "Battery backups through Network UPS Tools."),
        "alarm" => ("alarm", "security", "A home alarm with codes and sirens."),
        "adaptive_lighting" => ("adaptive_lighting", "lights", "Lights that follow the sun through the day."),
        "powercalc" => ("powercalc", "energy", "Estimates of what your devices use."),
        "scheduler" => ("scheduler", "other", "Weekly schedules and bin days."),
        "room_presence" => ("room_presence", "sensors", "Which room people are in, from Bluetooth."),
        "nest" => ("nest", "climate", "Google Nest thermostats and cameras."),
        "sonoff" => ("sonoff", "lights", "Sonoff switches and plugs on your network."),
        "meross" => ("meross", "lights", "Meross plugs and switches on your network."),
        "govee" => ("govee", "lights", "Govee lights on your network."),
        "bambu" => ("bambu", "other", "Bambu Lab 3D printers."),
        "hvac" => ("hvac", "climate", "Thermostats, heat pumps and air conditioners."),
        "federation" => ("federation", "hubs", "Other Totem hubs linked to this one."),
        _ => return None,
    };
    Some(entry)
}

/// A problem with one field, answered as `422`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    /// `invalid_field` or `host_not_local`.
    pub code: &'static str,
    /// The app-facing field key.
    pub field: String,
    /// One plain sentence.
    pub message: String,
}

impl FieldError {
    fn invalid(field: &str, message: impl Into<String>) -> Self {
        Self {
            code: "invalid_field",
            field: field.to_string(),
            message: message.into(),
        }
    }
}

/// Checked values: non-secret values and secrets kept apart.
#[derive(Default, Clone)]
pub struct Validated {
    /// Non-secret values, keyed by field key.
    pub values: BTreeMap<String, Value>,
    /// Secrets that were sent, keyed by field key.
    pub secrets: BTreeMap<String, Zeroizing<String>>,
}

impl std::fmt::Debug for Validated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Validated")
            .field("values", &self.values)
            .field("secrets", &self.secrets.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Validated {
    /// A string value.
    pub fn str(&self, key: &str) -> Option<&str> {
        self.values.get(key).and_then(Value::as_str)
    }

    /// A number value.
    pub fn f64(&self, key: &str) -> Option<f64> {
        self.values.get(key).and_then(Value::as_f64)
    }

    /// A port value.
    pub fn port(&self) -> Option<u16> {
        self.f64("port").and_then(|port| u16::try_from(port as i64).ok())
    }

    /// A toggle value.
    pub fn toggle(&self, key: &str) -> Option<bool> {
        self.values.get(key).and_then(Value::as_bool)
    }
}

/// Longest accepted text value.
const MAX_TEXT_CHARS: usize = 256;
/// Longest accepted secret value.
const MAX_SECRET_BYTES: usize = 4096;
/// Longest accepted address.
const MAX_HOST_CHARS: usize = 253;

/// Checks `submitted` against `spec`.
///
/// `current` holds the saved non-secret values (on a change, unsent fields keep them) and
/// `saved_secrets` the secret fields that already have a saved value, which a change may
/// leave out. Unknown keys are refused, so a request can never set a setting the form does
/// not show. One error is returned at a time, in field order.
pub fn validate_values(
    spec: &Spec,
    submitted: &FieldValues,
    current: &BTreeMap<String, Value>,
    saved_secrets: &BTreeSet<String>,
    local_cidrs: &[String],
) -> Result<Validated, FieldError> {
    if let Some(unknown) = submitted.keys().find(|key| spec.field(key).is_none()) {
        return Err(FieldError::invalid(
            unknown,
            "That setting is not part of this form. Update the app and try again.",
        ));
    }
    let mut out = Validated::default();
    for field in spec.fields {
        let sent = submitted.get(field.key).filter(|value| !is_blank(value));
        let value = match (sent, field.kind) {
            (Some(value), FieldKind::Secret) => {
                out.secrets
                    .insert(field.key.to_string(), check_secret(field, value)?);
                continue;
            }
            (None, FieldKind::Secret) => {
                if field.required && !saved_secrets.contains(field.key) {
                    return Err(missing(field));
                }
                continue;
            }
            (Some(value), _) => check_value(field, value, local_cidrs)?,
            (None, _) => match current.get(field.key) {
                Some(saved) => saved.clone(),
                None if field.required => return Err(missing(field)),
                None => match field.form_field().default {
                    Some(default) => default,
                    None => continue,
                },
            },
        };
        out.values.insert(field.key.to_string(), value);
    }
    Ok(out)
}

fn is_blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.trim().is_empty(),
        _ => false,
    }
}

fn missing(field: &FieldSpec) -> FieldError {
    let message = match field.kind {
        FieldKind::Host => HOST_NOT_LOCAL_MESSAGE.to_string(),
        _ => format!("Enter the {}.", field.label.to_lowercase()),
    };
    FieldError::invalid(field.key, message)
}

fn check_value(field: &FieldSpec, value: &Value, local_cidrs: &[String]) -> Result<Value, FieldError> {
    match field.kind {
        FieldKind::Text => {
            let text = value
                .as_str()
                .ok_or_else(|| FieldError::invalid(field.key, format!("Enter the {} as text.", field.label.to_lowercase())))?
                .trim();
            if text.chars().count() > MAX_TEXT_CHARS || text.chars().any(char::is_control) {
                return Err(FieldError::invalid(
                    field.key,
                    format!("The {} is too long or has characters the hub can't use.", field.label.to_lowercase()),
                ));
            }
            Ok(Value::from(text))
        }
        FieldKind::Host => {
            let raw = value
                .as_str()
                .ok_or_else(|| FieldError::invalid(field.key, HOST_NOT_LOCAL_MESSAGE))?;
            check_host(field, raw, local_cidrs).map(Value::from)
        }
        FieldKind::Number => {
            let number = match value {
                Value::Number(number) => number.as_f64(),
                Value::String(text) => text.trim().parse::<f64>().ok(),
                _ => None,
            }
            .filter(|number| number.is_finite())
            .ok_or_else(|| FieldError::invalid(field.key, format!("Enter the {} as a number.", field.label.to_lowercase())))?;
            if let Some((min, max)) = field.range {
                if !(min..=max).contains(&number) {
                    return Err(FieldError::invalid(
                        field.key,
                        format!(
                            "Enter a {} between {} and {}.",
                            field.label.to_lowercase(),
                            number_value(min),
                            number_value(max)
                        ),
                    ));
                }
            }
            if field.key == "port" && number.fract() != 0.0 {
                return Err(FieldError::invalid(field.key, "Enter the port as a whole number."));
            }
            Ok(number_value(number))
        }
        FieldKind::Toggle => match value {
            Value::Bool(flag) => Ok(Value::Bool(*flag)),
            _ => Err(FieldError::invalid(field.key, format!("Turn {} on or off.", field.label.to_lowercase()))),
        },
        FieldKind::Select => {
            let chosen = value.as_str().unwrap_or_default();
            if field.options.iter().any(|(option, _)| *option == chosen) {
                Ok(Value::from(chosen))
            } else {
                Err(FieldError::invalid(
                    field.key,
                    format!("Choose one of the options for {}.", field.label.to_lowercase()),
                ))
            }
        }
        FieldKind::Secret => Err(FieldError::invalid(field.key, "This field takes a secret.")),
    }
}

fn check_secret(field: &FieldSpec, value: &Value) -> Result<Zeroizing<String>, FieldError> {
    let Some(text) = value.as_str() else {
        return Err(FieldError::invalid(
            field.key,
            format!("Enter the {} as text.", field.label.to_lowercase()),
        ));
    };
    let text = text.trim();
    if text.len() > MAX_SECRET_BYTES || text.chars().any(char::is_control) {
        return Err(FieldError::invalid(
            field.key,
            format!("The {} is too long or has characters the hub can't use.", field.label.to_lowercase()),
        ));
    }
    if field.key == "setup_code" && !is_setup_code_shape(text) {
        return Err(FieldError::invalid(
            field.key,
            "Enter the 8-digit setup code, like 482-91-375.",
        ));
    }
    Ok(Zeroizing::new(text.to_string()))
}

/// `XXX-XX-XXX` (strength is checked again by the guided setup).
fn is_setup_code_shape(code: &str) -> bool {
    let bytes = code.as_bytes();
    bytes.len() == 10
        && bytes[3] == b'-'
        && bytes[6] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 3 || index == 6 || byte.is_ascii_digit())
}

/// Checks an address: a bare host on the home network, never a URL.
///
/// Discovery hints go through the same check when the integration is added, so a hostile
/// announcement on the network cannot point the hub anywhere else.
pub fn check_host(field: &FieldSpec, raw: &str, local_cidrs: &[String]) -> Result<String, FieldError> {
    let value = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if value.is_empty()
        || value.len() > MAX_HOST_CHARS
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(FieldError::invalid(field.key, HOST_NOT_LOCAL_MESSAGE));
    }
    let ip = value.parse::<IpAddr>().ok();
    if ip.is_none() && value.contains(['/', '?', '#', '@', ':', '\\']) {
        return Err(FieldError::invalid(field.key, HOST_NOT_LOCAL_MESSAGE));
    }
    if field.ip_only && ip.is_none() {
        return Err(FieldError::invalid(
            field.key,
            "Enter the accessory's IP address, like 192.168.1.60.",
        ));
    }
    let not_local = || FieldError {
        code: "host_not_local",
        field: field.key.to_string(),
        message: HOST_NOT_LOCAL_MESSAGE.to_string(),
    };
    if totem_adapter_setup::is_metadata_host(value) {
        return Err(not_local());
    }
    match ip {
        Some(ip) => {
            if ip.is_unspecified() || ip.is_multicast() || !totem_adapter_vault::network::ip_in_cidrs(ip, local_cidrs) {
                return Err(not_local());
            }
            Ok(ip.to_string())
        }
        None => {
            let lower = value.to_ascii_lowercase();
            let label_ok = |text: &str| {
                !text.is_empty()
                    && text
                        .split('.')
                        .all(|label| !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
            };
            let local_name = lower == "localhost"
                || lower
                    .strip_suffix(".local")
                    .is_some_and(label_ok)
                || (!lower.contains('.') && label_ok(&lower));
            if local_name {
                Ok(lower)
            } else {
                Err(not_local())
            }
        }
    }
}

/// The CIDR list a section is pinned to: just `host` when it is an IP address, otherwise
/// the home-network ranges (a `.local` name can resolve to any of them).
pub fn pinned_cidrs(host: &str, local_cidrs: &[String]) -> Vec<String> {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => vec![format!("{v4}/32")],
        Ok(IpAddr::V6(v6)) => vec![format!("{v6}/128")],
        Err(_) => local_cidrs.to_vec(),
    }
}

/// Host part for a URL: IPv6 literals get brackets.
fn url_host(host: &str) -> String {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => host.to_string(),
    }
}

/// What [`build_section`] needs besides the values.
pub struct SectionContext<'a> {
    pub data_dir: &'a std::path::Path,
    pub local_cidrs: &'a [String],
    /// `true` under `safety_profile = side_by_side_readonly`.
    pub watch_only: bool,
}

/// The TOML key the section lives under in totem.toml.
pub fn section_key(id: &str) -> &str {
    match id {
        "homekit_controller" => "homekit_controllers",
        other => other,
    }
}

/// Builds the exact section a person would write, from checked values and saved-secret
/// handles (`field key -> secret://...`). The hub then writes it as the managed file.
pub fn build_section(
    id: &str,
    values: &Validated,
    handles: &BTreeMap<String, String>,
    enabled: bool,
    ctx: &SectionContext<'_>,
) -> Option<toml::Table> {
    let mut table = toml::Table::new();
    table.insert("enabled".into(), toml::Value::Boolean(enabled));
    let host = values.str("host").unwrap_or_default().to_string();
    let port = values.port();
    let pin = |table: &mut toml::Table| {
        table.insert(
            "allowed_cidrs".into(),
            toml::Value::Array(
                pinned_cidrs(&host, ctx.local_cidrs)
                    .into_iter()
                    .map(toml::Value::String)
                    .collect(),
            ),
        );
    };
    let put_str = |table: &mut toml::Table, key: &str, value: String| {
        table.insert(key.into(), toml::Value::String(value));
    };
    let handle = |key: &str| handles.get(key).cloned();
    match id {
        "weather" | "sun" => {
            if id == "weather" {
                put_str(&mut table, "provider", "metno".into());
            }
            table.insert("latitude".into(), toml::Value::Float(values.f64("latitude")?));
            table.insert("longitude".into(), toml::Value::Float(values.f64("longitude")?));
        }
        "lifx" => {}
        "zwave" => {
            put_str(&mut table, "server_url", format!("ws://{}:{}", url_host(&host), port?));
            pin(&mut table);
        }
        "matter" => {
            put_str(&mut table, "ws_url", format!("ws://{}:{}/ws", url_host(&host), port?));
            pin(&mut table);
        }
        "zigbee" | "mqtt" => {
            put_str(&mut table, "host", host.clone());
            table.insert("port".into(), toml::Value::Integer(i64::from(port?)));
            if let Some(username) = values.str("username").filter(|u| !u.is_empty()) {
                put_str(&mut table, "username", username.to_string());
            }
            if let Some(password) = handle("password") {
                put_str(&mut table, "password", password);
            }
            pin(&mut table);
        }
        "esphome" => {
            put_str(&mut table, "host", host.clone());
            table.insert("port".into(), toml::Value::Integer(i64::from(port?)));
            if let Some(key) = handle("encryption_key") {
                put_str(&mut table, "encryption_key", key);
            }
            pin(&mut table);
        }
        "ha_bridge" => {
            put_str(
                &mut table,
                "ws_url",
                format!("ws://{}:{}/api/websocket", url_host(&host), port?),
            );
            put_str(&mut table, "token", handle("token")?);
            let read_only = ctx.watch_only || values.toggle("watch_only").unwrap_or(true);
            table.insert("read_only".into(), toml::Value::Boolean(read_only));
            pin(&mut table);
        }
        "hue" => {
            put_str(&mut table, "base_url", format!("https://{}", url_host(&host)));
            put_str(&mut table, "application_key", handle("application_key")?);
            pin(&mut table);
        }
        "homekit_controller" => {
            put_str(&mut table, "target", format!("{}:{}", url_host(&host), port?));
            put_str(&mut table, "setup_code", handle("setup_code")?);
            put_str(
                &mut table,
                "pairing_store_path",
                ctx.data_dir
                    .join("homekit-controller-pairings.json")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        "homekit" => {
            put_str(&mut table, "bind_addr", APPLE_HOME_BIND_ADDR.into());
        }
        _ => return None,
    }
    Some(table)
}

/// Renders a section as the managed file's contents.
pub fn render_managed_file(id: &str, section: toml::Table) -> String {
    let mut doc = toml::Table::new();
    let key = section_key(id).to_string();
    if id == "homekit_controller" {
        doc.insert(key, toml::Value::Array(vec![toml::Value::Table(section)]));
    } else {
        doc.insert(key, toml::Value::Table(section));
    }
    let body = toml::to_string(&doc).unwrap_or_default();
    format!(
        "# Saved by the Totem app. Change it from the app, or remove this file and add the\n\
         # same section to totem.toml to manage it there.\n{body}"
    )
}

/// Saved settings of an integration, for the settings screen.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SavedValues {
    pub enabled: bool,
    /// Non-secret values by field key.
    pub values: BTreeMap<String, Value>,
    /// Secret field key to whether a value is saved.
    pub secrets: BTreeMap<String, bool>,
    /// `secret://` handles the section refers to, by secret field key.
    pub handles: BTreeMap<String, String>,
}

/// Reads the saved settings of `id` back out of `config`. Secrets are reported only as
/// saved or not; their handles are returned for the hub's own use and never sent.
pub fn values_from_config(id: &str, config: &DaemonConfig) -> Option<SavedValues> {
    let mut saved = SavedValues::default();
    let values = &mut saved.values;
    fn put(values: &mut BTreeMap<String, Value>, key: &str, value: Value) {
        values.insert(key.to_string(), value);
    }
    fn host_port(values: &mut BTreeMap<String, Value>, url: &str, with_port: bool) {
        if let Ok(parsed) = url::Url::parse(url) {
            if let Some(host) = parsed.host_str() {
                put(values, "host", Value::from(host.trim_matches(['[', ']'])));
            }
            if let Some(port) = parsed.port_or_known_default().filter(|_| with_port) {
                put(values, "port", Value::from(port));
            }
        }
    }
    let mut secrets: Vec<(&str, Option<String>)> = Vec::new();
    let enabled = match id {
        "weather" => {
            let section = config.weather.as_ref()?;
            put(values, "latitude", number_value(section.latitude));
            put(values, "longitude", number_value(section.longitude));
            section.enabled
        }
        "sun" => {
            let section = config.sun.as_ref()?;
            put(values, "latitude", number_value(section.latitude));
            put(values, "longitude", number_value(section.longitude));
            section.enabled
        }
        "lifx" => config.lifx.as_ref()?.enabled,
        "zwave" => {
            let section = config.zwave.as_ref()?;
            host_port(values, &section.server_url, true);
            section.enabled
        }
        "matter" => {
            let section = config.matter.as_ref()?;
            host_port(values, &section.ws_url, true);
            section.enabled
        }
        "ha_bridge" => {
            let section = config.ha_bridge.as_ref()?;
            host_port(values, &section.ws_url, true);
            put(values, "watch_only", Value::Bool(section.read_only));
            secrets.push(("token", Some(section.token.clone()).filter(|t| !t.is_empty())));
            section.enabled
        }
        "hue" => {
            let section = config.hue.as_ref()?;
            host_port(values, &section.base_url, false);
            secrets.push((
                "application_key",
                Some(section.application_key.clone()).filter(|t| !t.is_empty()),
            ));
            section.enabled
        }
        "mqtt" => {
            let section = config.mqtt.as_ref()?;
            put(values, "host", Value::from(section.host.clone()));
            put(values, "port", Value::from(section.port));
            if let Some(username) = &section.username {
                put(values, "username", Value::from(username.clone()));
            }
            secrets.push(("password", section.password.clone()));
            section.enabled
        }
        "zigbee" => {
            let section = config.zigbee.as_ref()?;
            put(values, "host", Value::from(section.host.clone()));
            put(values, "port", Value::from(section.port));
            if let Some(username) = &section.username {
                put(values, "username", Value::from(username.clone()));
            }
            secrets.push(("password", section.password.clone()));
            section.enabled
        }
        "esphome" => {
            let section = config.esphome.as_ref()?;
            put(values, "host", Value::from(section.host.clone()));
            put(values, "port", Value::from(section.port));
            secrets.push(("encryption_key", section.encryption_key.clone()));
            section.enabled
        }
        "homekit_controller" => {
            let all = config.all_homekit_controllers();
            let section = all.first()?;
            if let Some(target) = section.target {
                put(values, "host", Value::from(target.ip().to_string()));
                put(values, "port", Value::from(target.port()));
            }
            secrets.push(("setup_code", section.setup_code.clone()));
            all.iter().any(|section| section.enabled)
        }
        "homekit" => config.homekit.as_ref()?.enabled,
        _ => return None,
    };
    saved.enabled = enabled;
    for (key, value) in secrets {
        let value = value.filter(|value| !value.trim().is_empty());
        if key != "application_key" {
            saved.secrets.insert(key.to_string(), value.is_some());
        }
        if let Some(handle) = value.filter(|value| crate::config::is_vault_handle(value)) {
            saved.handles.insert(key.to_string(), handle);
        }
    }
    Some(saved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn local() -> Vec<String> {
        totem_adapter_setup::default_local_cidrs()
    }

    fn values(raw: Value) -> FieldValues {
        raw.as_object().cloned().unwrap_or_default()
    }

    fn check(id: &str, raw: Value) -> Result<Validated, FieldError> {
        validate_values(
            &spec(id).expect("listed"),
            &values(raw),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &local(),
        )
    }

    #[test]
    fn hub_parts_are_not_listed_and_every_listed_id_is_known() {
        for hidden in ["discovery", "setup", "backup", "config", "diagnostics", "helpers", "health"] {
            assert!(spec(hidden).is_none(), "{hidden} must not be in the catalog");
        }
        let listed: Vec<&str> = catalog_ids().collect();
        assert!(listed.len() > 40);
        for id in &listed {
            assert!(crate::integrations::INTEGRATION_IDS.contains(id));
            let spec = spec(id).expect("spec");
            assert!(spec.summary.ends_with('.'), "{id} summary is a sentence");
        }
        let addable: BTreeSet<&str> = addable_ids().collect();
        let expected: BTreeSet<&str> = [
            "weather", "sun", "zwave", "zigbee", "lifx", "ha_bridge", "esphome", "mqtt",
            "matter", "hue", "homekit_controller", "homekit",
        ]
        .into_iter()
        .collect();
        assert_eq!(addable, expected);
        assert_eq!(spec("insteon").unwrap().add_method(), AddMethod::ConfigFile);
        assert_eq!(spec("hue").unwrap().add_method(), AddMethod::Pairing);
    }

    #[test]
    fn nest_is_cloud_and_says_it_needs_a_sign_in() {
        let nest = spec("nest").unwrap();
        assert_eq!(nest.connection, IntegrationConnection::Cloud);
        assert_eq!(nest.add_method(), AddMethod::ConfigFile);
        assert_eq!(nest.config_file_reason(), NEEDS_CLOUD_SIGN_IN_MESSAGE);
        assert_eq!(spec("sonos").unwrap().config_file_reason(), CONFIG_FILE_MESSAGE);
    }

    #[test]
    fn hue_catalog_entry_matches_the_wire_example() {
        let hue = spec("hue").unwrap();
        let field = serde_json::to_value(hue.fields[0].form_field()).unwrap();
        assert_eq!(
            field,
            json!({"key":"host","label":"Bridge address","kind":"host","required":true,
                   "help":"Shown in the Hue app under Settings, Bridges.","default":null})
        );
        let step = serde_json::to_value(hue.steps[0].catalog_step()).unwrap();
        assert_eq!(
            step,
            json!({"id":"press_link_button","title":"Press the link button",
                   "message":"Press the round button on top of the bridge, then select Continue.","physical":true})
        );
    }

    #[test]
    fn addresses_must_be_on_the_home_network() {
        assert_eq!(check("mqtt", json!({"host":"192.0.2.20"})).unwrap_err().code, "host_not_local");
        assert_eq!(check("mqtt", json!({"host":"8.8.8.8"})).unwrap_err().code, "host_not_local");
        assert_eq!(check("mqtt", json!({"host":"broker.example.com"})).unwrap_err().code, "host_not_local");
        let metadata = check("mqtt", json!({"host":"169.254.169.254"})).unwrap_err();
        assert_eq!((metadata.code, metadata.field.as_str()), ("host_not_local", "host"));
        assert_eq!(metadata.message, HOST_NOT_LOCAL_MESSAGE);
        for url_like in ["http://192.168.1.20", "192.168.1.20:1883", "192.168.1.20/x", "a@192.168.1.20", ""] {
            let err = check("mqtt", json!({"host": url_like})).unwrap_err();
            assert_eq!(err.code, "invalid_field", "{url_like}");
        }
        let ok = check("mqtt", json!({"host":" 192.168.1.20 ","port":"1884"})).unwrap();
        assert_eq!(ok.str("host"), Some("192.168.1.20"));
        assert_eq!(ok.port(), Some(1884));
        assert_eq!(check("mqtt", json!({"host":"broker.local"})).unwrap().str("host"), Some("broker.local"));
        assert_eq!(check("mqtt", json!({"host":"fd00::20"})).unwrap().str("host"), Some("fd00::20"));
        assert!(check("homekit_controller", json!({"host":"lamp.local","port":5000,"setup_code":"482-91-375"})).is_err());
    }

    #[test]
    fn unknown_fields_are_refused_so_no_url_or_internal_setting_can_be_set() {
        for key in ["base_url", "ws_url", "server_url", "owned_prefix", "allowed_cidrs", "enabled"] {
            let err = check("zwave", json!({"host":"192.168.1.30", key: "x"})).unwrap_err();
            assert_eq!((err.code, err.field.as_str()), ("invalid_field", key));
        }
    }

    #[test]
    fn numbers_required_fields_and_defaults() {
        let err = check("weather", json!({"latitude": 52.37})).unwrap_err();
        assert_eq!((err.field.as_str(), err.message.as_str()), ("longitude", "Enter the longitude."));
        let err = check("weather", json!({"latitude": 91, "longitude": 4.9})).unwrap_err();
        assert_eq!(err.message, "Enter a latitude between -90 and 90.");
        let ok = check("weather", json!({"latitude": 52.37, "longitude": "4.9"})).unwrap();
        assert_eq!(ok.f64("longitude"), Some(4.9));
        let ok = check("zwave", json!({"host":"192.168.1.30"})).unwrap();
        assert_eq!(ok.port(), Some(3000));
        assert_eq!(check("zwave", json!({"host":"192.168.1.30","port":70000})).unwrap_err().field, "port");
    }

    #[test]
    fn secrets_are_kept_apart_and_a_change_may_leave_a_saved_one_out() {
        let spec = spec("ha_bridge").unwrap();
        let missing = validate_values(&spec, &values(json!({"host":"192.168.1.40"})), &BTreeMap::new(), &BTreeSet::new(), &local());
        assert_eq!(missing.unwrap_err().field, "token");
        let saved: BTreeSet<String> = ["token".to_string()].into_iter().collect();
        let current: BTreeMap<String, Value> = [("host".to_string(), json!("192.168.1.40"))].into_iter().collect();
        let ok = validate_values(&spec, &values(json!({"port": 8124})), &current, &saved, &local()).unwrap();
        assert!(ok.secrets.is_empty());
        assert_eq!(ok.str("host"), Some("192.168.1.40"));
        assert_eq!(ok.toggle("watch_only"), Some(true));
        let with_secret = validate_values(&spec, &values(json!({"host":"192.168.1.40","token":"abc"})), &BTreeMap::new(), &BTreeSet::new(), &local()).unwrap();
        assert!(!with_secret.values.contains_key("token"));
        assert!(!format!("{with_secret:?}").contains("abc"));
        let code = check("homekit_controller", json!({"host":"192.168.1.60","port":5001,"setup_code":"1234"}));
        assert_eq!(code.unwrap_err().field, "setup_code");
    }

    #[test]
    fn sections_pin_the_address_and_never_hold_a_secret() {
        let ctx = SectionContext {
            data_dir: std::path::Path::new("/var/lib/totem"),
            local_cidrs: &local(),
            watch_only: false,
        };
        let mqtt = check("mqtt", json!({"host":"192.168.1.20","username":"totem","password":"hunter2"})).unwrap();
        let handles: BTreeMap<String, String> = [("password".to_string(), "secret://adapters/mqtt/mqtt.x.password".to_string())].into_iter().collect();
        let section = build_section("mqtt", &mqtt, &handles, true, &ctx).unwrap();
        let file = render_managed_file("mqtt", section);
        assert!(file.contains("[mqtt]"));
        assert!(file.contains("allowed_cidrs = [\"192.168.1.20/32\"]"));
        assert!(file.contains("password = \"secret://adapters/mqtt/mqtt.x.password\""));
        assert!(!file.contains("hunter2"));
        let parsed = crate::config::DaemonConfig::from_toml_str(&format!(
            "[daemon]\ndata_dir = \"/tmp/x\"\nstate_db = \"/tmp/x/state.db\"\n{file}"
        ))
        .expect("the managed file is a valid section");
        assert_eq!(parsed.mqtt.unwrap().port, 1883);

        let named = check("zwave", json!({"host":"zwave.local","port":3000})).unwrap();
        let zwave = build_section("zwave", &named, &BTreeMap::new(), true, &ctx).unwrap();
        assert_eq!(zwave["server_url"].as_str(), Some("ws://zwave.local:3000"));
        assert_eq!(zwave["allowed_cidrs"].as_array().map(Vec::len), Some(local().len()));

        let ha = check("ha_bridge", json!({"host":"192.168.1.40","token":"t","watch_only":false})).unwrap();
        let handles: BTreeMap<String, String> = [("token".to_string(), "secret://adapters/ha-bridge/ha.x.access_token".to_string())].into_iter().collect();
        let watch_ctx = SectionContext { watch_only: true, ..ctx };
        let forced = build_section("ha_bridge", &ha, &handles, true, &watch_ctx).unwrap();
        assert_eq!(forced["read_only"].as_bool(), Some(true));
    }

    #[test]
    fn settings_read_back_without_secret_values() {
        let config = crate::config::DaemonConfig::from_toml_str(
            "[daemon]\ndata_dir = \"/tmp/x\"\nstate_db = \"/tmp/x/state.db\"\n\
             [mqtt]\nenabled = true\nhost = \"192.168.1.20\"\nport = 1883\nusername = \"totem\"\n\
             password = \"secret://adapters/mqtt/mqtt.x.password\"\n",
        )
        .unwrap();
        let saved = values_from_config("mqtt", &config).unwrap();
        assert!(saved.enabled);
        assert_eq!(saved.values["host"], json!("192.168.1.20"));
        assert_eq!(saved.values["username"], json!("totem"));
        assert!(!saved.values.contains_key("password"));
        assert_eq!(saved.secrets["password"], true);
        assert_eq!(saved.handles["password"], "secret://adapters/mqtt/mqtt.x.password");
    }

    #[test]
    fn device_control_flags_match_the_watch_only_rule() {
        // Every addable integration's flag agrees with what validate() refuses in watch-only mode.
        let dir = "/tmp/x";
        let base = format!(
            "[daemon]\ndata_dir = \"{dir}\"\nstate_db = \"{dir}/state.db\"\nsafety_profile = \"side_by_side_readonly\"\n[flows]\nenabled = false\n"
        );
        let ctx = SectionContext {
            data_dir: std::path::Path::new(dir),
            local_cidrs: &local(),
            watch_only: true,
        };
        let samples = [
            ("weather", json!({"latitude": 1, "longitude": 2})),
            ("sun", json!({"latitude": 1, "longitude": 2})),
            ("zwave", json!({"host": "192.168.1.30"})),
            ("zigbee", json!({"host": "192.168.1.31"})),
            ("lifx", json!({})),
            ("ha_bridge", json!({"host": "192.168.1.40", "token": "t"})),
            ("esphome", json!({"host": "192.168.1.50"})),
            ("mqtt", json!({"host": "192.168.1.20"})),
            ("matter", json!({"host": "192.168.1.32"})),
            ("hue", json!({"host": "192.168.1.10"})),
            ("homekit_controller", json!({"host": "192.168.1.60", "port": 5001, "setup_code": "482-91-375"})),
            ("homekit", json!({})),
        ];
        let handles: BTreeMap<String, String> = [
            ("token", "secret://adapters/ha-bridge/ha.x.access_token"),
            ("application_key", "secret://adapters/hue/hue.x.application_key"),
            ("setup_code", "secret://adapters/homekit-controller/homekit.x.setup_code"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        for (id, raw) in samples {
            let spec = spec(id).unwrap();
            let checked = check(id, raw).unwrap();
            let section = build_section(id, &checked, &handles, true, &ctx).unwrap();
            let file = render_managed_file(id, section);
            let result = crate::config::DaemonConfig::from_toml_str(&format!("{base}{file}"));
            assert_eq!(result.is_err(), spec.controls_devices, "{id}: {result:?}");
        }
    }
}
