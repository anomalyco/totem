//! What the app may add, and the forms it takes: the pure half of app-managed integrations.
//!
//! `config.rs` derives no schema, so every integration has a hand-written entry here. An
//! entry names its app-facing fields, the steps a person takes, and how its values become
//! the exact TOML section a person would write in wrath.toml. Keeping the forms
//! hand-written also keeps internal settings (owned prefixes, CIDR lists, client ids,
//! adapter names) out of the app: they are fixed here or derived from the address and the
//! name a person gives each device.
//!
//! Every integration the hub can start is accounted for ([`spec`] and [`hub_part_reason`]):
//! it is added with a form or a pairing, or it carries a worded reason why it is set up
//! in wrath.toml instead.
//!
//! Nothing here touches the disk, the vault or the network, so every rule is unit tested:
//!
//! - [`spec`] / [`catalog_ids`]: the catalog itself.
//! - [`validate_values`]: field checks, including the home-network rule for addresses and
//!   the "add another device" groups.
//! - [`build_section`]: values and saved-secret handles to a TOML section.
//! - [`secret_target`] / [`secret_value`]: where and how a typed secret is sealed.
//! - [`values_from_config`]: the reverse, for the settings screen (never a secret).

mod household;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::Value;
use wrath_adapter_setup::SetupFlowKind;
use wrath_protocol::{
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
pub const NEEDS_CLOUD_SIGN_IN_MESSAGE: &str = "Google Nest needs a sign-in with your Google account, which the app can't do. You can set it up in the hub's wrath.toml file; the Google Nest guide shows how.";

/// Shown for Genie Aladdin Connect, which needs a sign-in the app cannot do.
pub const ALADDIN_SIGN_IN_MESSAGE: &str = "Genie Aladdin Connect needs a sign-in with your Genie account, which the app can't do. You can set it up in the hub's wrath.toml file; the Genie Aladdin Connect guide shows how.";

/// Shown for an integration that is set up only in wrath.toml and has no reason of its own.
pub const CONFIG_FILE_MESSAGE: &str =
    "This integration is set up in the hub's wrath.toml file. Its guide shows how.";

/// Shown in place of settings for an integration written in wrath.toml.
pub const MANAGED_BY_CONFIG_FILE_MESSAGE: &str =
    "Set up in the hub's wrath.toml file. Change it there, then restart the hub.";

/// Default Apple Home bridge address when it is added from the app: every network connection
/// of the hub's computer (Apple Home devices must reach it), on the usual HomeKit port.
pub const APPLE_HOME_BIND_ADDR: &str = "[::]:51826";

/// Default Apple Home bridge port.
pub const APPLE_HOME_PORT: u16 = crate::config::DEFAULT_HOMEKIT_PORT;

/// Message for a password given without the user name it only works with.
pub const PASSWORD_NEEDS_USER_MESSAGE: &str =
    "A password needs a user name. Give the user name too, or leave the password out.";

/// Message when two devices in one form share a name.
pub const DUPLICATE_NAME_MESSAGE: &str = "Give each device its own name.";

/// How an addable integration gets its settings and secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// Values map straight onto the section; secrets are sealed by the hub.
    Generic,
    /// Values run through a guided setup flow, which checks them and seals the secrets.
    Flow(SetupFlowKind),
    /// Philips Hue: an address, then the bridge's link button.
    HueLink,
    /// Lutron Caseta: an address, then the bridge's pairing button. The hub runs the
    /// certificate exchange and keeps the certificates in its vault.
    LutronLink,
    /// The Apple Home bridge: the code is shown after it is turned on.
    AppleHome,
    /// Only through wrath.toml.
    ConfigFile,
}

/// How a typed secret becomes the value sealed in the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seal {
    /// As typed.
    Plain,
    /// `{"username": <the text field named here>, "password": <the secret>}`.
    WithUser(&'static str),
    /// The lowercase MD5 hex digest the device firmware expects instead of the password.
    Md5Hex,
}

/// One app-facing field.
#[derive(Debug, Clone, Copy)]
pub struct FieldSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub kind: FieldKind,
    pub required: bool,
    pub help: &'static str,
    /// Prefill for text.
    pub default_text: Option<&'static str>,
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
    /// A select whose options are the serial ports the hub can see.
    pub serial_ports: bool,
    /// The sub-form of every item of a group.
    pub items: &'static [FieldSpec],
    /// The most items a group takes.
    pub max_items: u32,
    /// How a secret is sealed.
    pub seal: Seal,
    /// A text field that only feeds a secret ([`Seal::WithUser`]): never saved in the
    /// section, so it is never read back.
    pub feeds_secret: bool,
    /// `(select key, option)`: a field of a group item that only applies while the item's
    /// select has that option. Otherwise it must be left empty, and a secret saved for it is
    /// dropped, so a secret is only ever used with the settings it was saved for.
    pub only_when: Option<(&'static str, &'static str)>,
    /// The key of the field beside this one that it only works with: a password that is
    /// only used with a user name. Given without it, the form is refused on that field, so
    /// the password is never taken and then left unused.
    pub needs: Option<&'static str>,
}

impl FieldSpec {
    const fn base(key: &'static str, label: &'static str, kind: FieldKind, help: &'static str) -> Self {
        Self {
            key,
            label,
            kind,
            required: false,
            help,
            default_text: None,
            default_number: None,
            default_toggle: None,
            range: None,
            ip_only: false,
            options: &[],
            serial_ports: false,
            items: &[],
            max_items: 0,
            seal: Seal::Plain,
            feeds_secret: false,
            only_when: None,
            needs: None,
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

    const fn ip_only(mut self) -> Self {
        self.ip_only = true;
        self
    }

    const fn sealed(mut self, seal: Seal) -> Self {
        self.seal = seal;
        self
    }

    const fn feeds_secret(mut self) -> Self {
        self.feeds_secret = true;
        self
    }

    const fn needs(mut self, other: &'static str) -> Self {
        self.needs = Some(other);
        self
    }

    const fn only_when(mut self, select: &'static str, option: &'static str) -> Self {
        self.only_when = Some((select, option));
        self
    }

    /// The wire form shown in the catalog, with no serial ports to offer.
    pub fn form_field(&self) -> FormField {
        self.form_field_with(&[])
    }

    /// The wire form shown in the catalog; a serial-port select offers `serial_ports`.
    pub fn form_field_with(&self, serial_ports: &[String]) -> FormField {
        let options: Option<Vec<SelectOption>> = (self.kind == FieldKind::Select).then(|| {
            if self.serial_ports {
                serial_ports
                    .iter()
                    .map(|port| SelectOption {
                        value: port.clone(),
                        label: port.clone(),
                    })
                    .collect()
            } else {
                self.options
                    .iter()
                    .map(|(value, label)| SelectOption {
                        value: (*value).to_string(),
                        label: (*label).to_string(),
                    })
                    .collect()
            }
        });
        let default = match self.kind {
            FieldKind::Text => self.default_text.map(Value::from),
            FieldKind::Number => self.default_number.map(number_value),
            FieldKind::Toggle => self.default_toggle.map(Value::Bool),
            FieldKind::Select => options
                .as_ref()
                .and_then(|options| options.first())
                .map(|option| Value::from(option.value.clone())),
            _ => None,
        };
        let group = self.kind == FieldKind::Group;
        FormField {
            key: self.key.to_string(),
            label: self.label.to_string(),
            kind: self.kind,
            required: self.required,
            help: self.help.to_string(),
            default,
            options,
            fields: group.then(|| self.items.iter().map(|item| item.form_field_with(serial_ports)).collect()),
            max_items: group.then_some(self.max_items),
            add_label: group.then(|| match self.key {
                "users" => "Add another user".to_string(),
                "sensors" => "Add another sensor".to_string(),
                "channels" => "Add another channel".to_string(),
                "people" => "Add another person".to_string(),
                "zones" => "Add another place".to_string(),
                "bindings" => "Add another meter".to_string(),
                "rooms" => "Add another room".to_string(),
                "exclude" => "Add another exclusion".to_string(),
                _ => ADD_ANOTHER_LABEL.to_string(),
            }),
            only_when: self.only_when.map(|(field, value)| wrath_protocol::OnlyWhen {
                field: field.to_string(),
                value: value.to_string(),
            }),
        }
    }
}

/// Label of the button that adds one more item to a group.
pub const ADD_ANOTHER_LABEL: &str = "Add another device";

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
    /// Why it is set up in wrath.toml, for [`Engine::ConfigFile`].
    pub reason: &'static str,
}

impl Spec {
    /// How the app adds it.
    pub fn add_method(&self) -> AddMethod {
        match self.engine {
            Engine::Generic | Engine::Flow(_) | Engine::AppleHome => AddMethod::Form,
            Engine::HueLink | Engine::LutronLink => AddMethod::Pairing,
            Engine::ConfigFile => AddMethod::ConfigFile,
        }
    }

    /// Whether the app can add it at all (on a hub that allows it).
    pub fn addable(&self) -> bool {
        self.engine != Engine::ConfigFile
    }

    /// Whether it is added by a pairing with a button on the device.
    pub fn paired(&self) -> bool {
        matches!(self.engine, Engine::HueLink | Engine::LutronLink)
    }

    /// The top-level field with `key`.
    pub fn field(&self, key: &str) -> Option<&'static FieldSpec> {
        self.fields.iter().find(|field| field.key == key)
    }

    /// The field a value key names: `password`, or `devices.<name>.password` inside a group.
    pub fn field_at(&self, key: &str) -> Option<&'static FieldSpec> {
        let mut parts = key.splitn(3, '.');
        let first = parts.next()?;
        match (parts.next(), parts.next()) {
            (None, None) => self.field(first),
            (Some(_), Some(item_key)) => self
                .field(first)
                .filter(|group| group.kind == FieldKind::Group)
                .and_then(|group| group.items.iter().find(|item| item.key == item_key)),
            _ => None,
        }
    }

    /// Why the app cannot add it, when it cannot.
    pub fn config_file_reason(&self) -> &'static str {
        if self.reason.is_empty() {
            CONFIG_FILE_MESSAGE
        } else {
            self.reason
        }
    }

    /// Whether the app cannot add it because it needs an online sign-in.
    pub fn needs_cloud_sign_in(&self) -> bool {
        self.engine == Engine::ConfigFile && self.connection == IntegrationConnection::Cloud
    }
}

const fn text(key: &'static str, label: &'static str, help: &'static str) -> FieldSpec {
    FieldSpec::base(key, label, FieldKind::Text, help)
}

const fn secret(key: &'static str, label: &'static str, help: &'static str) -> FieldSpec {
    FieldSpec::base(key, label, FieldKind::Secret, help)
}

const fn toggle(key: &'static str, label: &'static str, help: &'static str, default: bool) -> FieldSpec {
    let mut field = FieldSpec::base(key, label, FieldKind::Toggle, help);
    field.default_toggle = Some(default);
    field
}

const fn select(
    key: &'static str,
    label: &'static str,
    help: &'static str,
    options: &'static [(&'static str, &'static str)],
) -> FieldSpec {
    let mut field = FieldSpec::base(key, label, FieldKind::Select, help);
    field.options = options;
    field.required = true;
    field
}

const fn host(label: &'static str, help: &'static str) -> FieldSpec {
    FieldSpec::base("host", label, FieldKind::Host, help).required()
}

const fn port(default: f64, help: &'static str) -> FieldSpec {
    FieldSpec::base("port", "Port", FieldKind::Number, help).number(Some(default), 1.0, 65535.0)
}

const fn group(
    key: &'static str,
    label: &'static str,
    help: &'static str,
    items: &'static [FieldSpec],
    max_items: u32,
) -> FieldSpec {
    let mut field = FieldSpec::base(key, label, FieldKind::Group, help).required();
    field.items = items;
    field.max_items = max_items;
    field
}

/// The name every device in a group is given; it also names it in the hub.
const DEVICE_NAME: FieldSpec = text(
    "name",
    "Name",
    "A short name, like Kitchen. Each device needs its own.",
)
.required();

/// Most devices one form takes.
const MAX_DEVICES: u32 = 32;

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
    )
    .needs("username"),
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
    toggle(
        "watch_only",
        "Watch only",
        "Show its devices here without controlling them.",
        true,
    ),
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
    )
    .needs("username"),
];

const MATTER_FIELDS: &[FieldSpec] = &[
    host("Matter server address", "The computer running the Matter server."),
    port(5580.0, "It is usually 5580."),
];

const HUE_FIELDS: &[FieldSpec] = &[host(
    "Bridge address",
    "Shown in the Hue app under Settings, Bridges.",
)];

const LUTRON_FIELDS: &[FieldSpec] = &[host(
    "Smart Bridge address",
    "Shown in the Lutron app under Settings, Advanced, Integration, Network Settings.",
)];

const HOMEKIT_CONTROLLER_FIELDS: &[FieldSpec] = &[
    host("Accessory address", "The accessory's address, for example 192.168.1.60.").ip_only(),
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

const INSTEON_FIELDS: &[FieldSpec] = &[{
    let mut field = select(
        "serial_port",
        "Modem",
        "The serial port the Insteon modem is plugged into. Plug it in first, then select Look again if it is not listed.",
        &[],
    );
    field.serial_ports = true;
    field
}];

const SHELLY_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The device's address, for example 192.168.1.21."),
    select(
        "family",
        "Type",
        "What the device switches.",
        &[("switch", "Switch or plug"), ("light", "Dimmer"), ("cover", "Shutter or blind")],
    ),
    secret(
        "password",
        "Password",
        "Only if you set a password on the device. Saved in the hub's vault.",
    ),
];

const TPLINK_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The device's address, for example 192.168.1.22."),
    select(
        "transport",
        "Model",
        "Older Kasa devices, or Tapo and newer Kasa devices.",
        &[("kasa", "Older Kasa"), ("klap", "Tapo or newer Kasa")],
    ),
    select(
        "kind",
        "Type",
        "What the device is. It is listed as this until it answers.",
        &[
            ("plug", "Plug or switch"),
            ("dimmer", "Dimmer"),
            ("bulb", "Bulb"),
            ("strip", "Power strip"),
        ],
    ),
    text(
        "email",
        "TP-Link account email",
        "Only for Tapo and newer Kasa devices. Kept in the hub's vault with the password.",
    )
    .feeds_secret()
    .only_when("transport", "klap"),
    secret(
        "password",
        "TP-Link account password",
        "Only for Tapo and newer Kasa devices. Saved in the hub's vault.",
    )
    .required()
    .sealed(Seal::WithUser("email"))
    .only_when("transport", "klap"),
];

const WLED_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The controller's address, for example 192.168.1.91."),
];

const SONOS_ITEMS: &[FieldSpec] = &[
    host("Address", "The speaker's address, for example 192.168.1.90."),
    text(
        "speaker_id",
        "Speaker ID",
        "Starts with RINCON_. The Sonos app shows it under the speaker's details.",
    )
    .required(),
];

const MEROSS_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The device's address, for example 192.168.1.102."),
    select(
        "family",
        "Type",
        "What the device is.",
        &[
            ("plug", "Plug"),
            ("outlet", "Power strip"),
            ("bulb", "Bulb"),
            ("garage", "Garage door opener"),
        ],
    ),
    secret("key", "Device key", "The device's key. Saved in the hub's vault.").required(),
];

const SONOFF_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The device's address, for example 192.168.1.101."),
    text("device_id", "Device ID", "The device's eWeLink ID.").required(),
    toggle("dimmer", "Dimmer", "Turn on for a dimmer.", false),
    secret(
        "key",
        "Device key",
        "Only for a device that encrypts its messages. Saved in the hub's vault.",
    ),
];

const GOVEE_ITEMS: &[FieldSpec] = &[host(
    "Address",
    "A light's address, for example 192.168.1.97. Only needed when a light is not found on its own.",
)
.ip_only()];

const LIFX_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host(
        "Address",
        "A bulb's address, for example 192.168.1.40. Only needed when a bulb is not found on its own.",
    )
    .ip_only(),
];

const WIZ_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host(
        "Address",
        "A light's address, for example 192.168.1.60. Only needed when a light is not found on its own.",
    )
    .ip_only(),
];

const TUYA_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The device's address, for example 192.168.1.95."),
    text("device_id", "Device ID", "From the Tuya developer site for your account.").required(),
    secret(
        "local_key",
        "Local key",
        "16 characters, from the Tuya developer site for your account. Saved in the hub's vault.",
    )
    .required(),
    select(
        "version",
        "Protocol version",
        "Shown on the Tuya developer site. It is usually 3.3.",
        &[("3.3", "3.3"), ("3.4", "3.4"), ("3.5", "3.5")],
    ),
];

const BAMBU_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The printer's address, shown on its screen under Network."),
    text("serial", "Serial number", "Shown on the printer's screen under Device.").required(),
    secret(
        "access_code",
        "Access code",
        "Shown on the printer's screen under Network. Saved in the hub's vault.",
    )
    .required(),
];

const CAMERA_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The camera's address, for example 192.168.1.80."),
    port(80.0, "It is usually 80. Some cameras use another, such as 8000 or 2020."),
    text("username", "User name", "The camera's sign-in. Leave empty if it has none."),
    secret(
        "password",
        "Password",
        "The camera's sign-in, saved in the hub's vault. With a password the hub uses a secure connection.",
    )
    .needs("username"),
];

const UPS_ITEMS: &[FieldSpec] = &[
    host(
        "Address",
        "The computer running Network UPS Tools, as an IP address like 192.168.1.5.",
    )
    .ip_only(),
    port(3493.0, "It is usually 3493."),
];

const APPLETV_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The Apple TV's address, for example 192.168.1.92."),
];

const CAST_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The device's address, for example 192.168.1.93."),
];

const TV_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The TV's address, for example 192.168.1.94."),
    select(
        "brand",
        "Brand",
        "LG and Samsung TVs ask you to accept the hub on the TV screen the first time. A Hisense TV shows a code to pair with.",
        &[
            ("webos", "LG"),
            ("tizen", "Samsung"),
            ("bravia", "Sony"),
            ("roku", "Roku"),
            ("vidaa", "Hisense / Vidaa"),
        ],
    ),
    secret(
        "key",
        "Pre-shared key",
        "Only for Sony TVs: the key set on the TV under Network, IP control. Saved in the hub's vault.",
    )
    .only_when("brand", "bravia"),
    secret(
        "tls",
        "Certificates",
        "Only for a Hisense TV that needs an encrypted connection: the JSON document with the TV's certificate and, for newer models, your client certificate and key. Saved in the hub's vault.",
    )
    .only_when("brand", "vidaa"),
];

/// The brand of TV that is paired after it is added, with a code on its screen.
const TV_PAIRED_BRAND: &str = "vidaa";
/// Where such a TV's pairing is kept, as a secret value key: `devices.<id>.pairing`. It is not
/// a field of the form. The hub writes it when the TV is paired, and it stays through every
/// change to the TV's settings until the TV is taken off the list or given another brand.
const TV_PAIRING_SLOT: &str = "pairing";

const FRIGATE_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The Frigate server's or camera's address."),
    select(
        "backend",
        "Type",
        "A Frigate video recorder, or a Reolink camera.",
        &[("frigate", "Frigate"), ("reolink", "Reolink camera")],
    ),
    secret(
        "token",
        "Access token",
        "Only for a Frigate server that asks for one. Saved in the hub's vault.",
    )
    .only_when("backend", "frigate"),
    text("username", "User name", "Only for Reolink cameras.")
        .feeds_secret()
        .only_when("backend", "reolink"),
    secret(
        "password",
        "Password",
        "Only for Reolink cameras. Saved in the hub's vault.",
    )
    .required()
    .sealed(Seal::WithUser("username"))
    .only_when("backend", "reolink"),
];

const SOLAR_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    select(
        "dialect",
        "Type",
        "What the device is.",
        &[
            ("envoy", "Enphase Envoy"),
            ("sunspec", "SunSpec inverter"),
            ("dsmr", "Smart meter reader"),
        ],
    ),
    FieldSpec {
        required: false,
        ..select("transport", "Connection", "Choose how the reader sends meter readings.",
            &[("tcp", "Direct connection"), ("mqtt", "MQTT broker")])
            .only_when("dialect", "dsmr")
    },
    host("Address", "The device's address, for example 192.168.1.70.").only_when("transport", "tcp"),
    FieldSpec::base("port", "Port", FieldKind::Number, "Leave blank for the device type's usual port.")
        .number(None, 1.0, 65535.0)
        .only_when("transport", "tcp"),
    text("topic", "MQTT topic", "Enter the exact topic for raw telegrams on the hub's MQTT broker.")
        .required()
        .only_when("transport", "mqtt"),
    secret(
        "token",
        "Access token",
        "Only for an Enphase Envoy that asks for one. Saved in the hub's vault.",
    )
    .only_when("dialect", "envoy"),
];

const EV_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The charger's address, for example 192.168.1.75."),
    text(
        "username",
        "User name",
        "Only if the charger's web page asks you to sign in. It is usually admin.",
    )
    .feeds_secret(),
    secret(
        "password",
        "Password",
        "Only if the charger's web page asks you to sign in. Saved in the hub's vault.",
    )
    .sealed(Seal::WithUser("username")),
];

const IRRIGATION_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The controller's address, for example 192.168.1.76."),
    secret(
        "password",
        "Password",
        "The controller's password. It is opendoor unless you changed it. Saved in the hub's vault.",
    )
    .required()
    .sealed(Seal::Md5Hex),
];

const VACUUM_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The robot's address, for example 192.168.1.77."),
];

const HVAC_ITEMS: &[FieldSpec] = &[
    DEVICE_NAME,
    host("Address", "The unit's address, for example 192.168.1.78."),
    select(
        "kind",
        "Type",
        "Venstar thermostats, or Midea, MrCool and Carrier air conditioners with newer firmware.",
        &[("venstar", "Venstar thermostat"), ("midea", "Midea air conditioner")],
    ),
];

macro_rules! device_group {
    ($items:expr, $help:expr) => {
        &[group("devices", "Devices", $help, $items, MAX_DEVICES)]
    };
}

const SHELLY_FIELDS: &[FieldSpec] = device_group!(SHELLY_ITEMS, "One entry per Shelly device.");

const ADAPTIVE_LIGHTING_FIELDS: &[FieldSpec] = &[group(
    "rooms",
    "Rooms",
    "Add one room per group. Turn on Sunrise and sunset to adjust the lights through the day.",
    &[text(
        "name",
        "Room name",
        "Use the name shown in Rooms. New lights in this room join automatically.",
    ).required()],
    wrath_adapter_adaptive_lighting::config::MAX_ZONES as u32,
)];

/// A switch that lives in the hub is only a name; it is kept at `/helpers/<name>`.
const HELPER_SWITCH_ITEMS: &[FieldSpec] = &[text(
    "name",
    "Name",
    "A short name, like Guest mode. Each switch needs its own.",
)
.required()];

/// Only on and off switches are added with the form; numbers, lists, timers, groups and meters
/// are written in wrath.toml, as the Helpers guide shows.
const HELPERS_FIELDS: &[FieldSpec] = &[group(
    "switches",
    "Switches",
    "One entry per switch. Routines and scenes can turn it on and off, like any switch. Numbers, choices, counters, timers, groups and meters are not part of this form: they are written in the hub's wrath.toml file (the Helpers section of the integrations guide shows each one), and the settings list them once they are there.",
    HELPER_SWITCH_ITEMS,
    MAX_DEVICES,
)];
const TPLINK_FIELDS: &[FieldSpec] = device_group!(TPLINK_ITEMS, "One entry per plug, switch or bulb.");
const WLED_FIELDS: &[FieldSpec] = device_group!(WLED_ITEMS, "One entry per WLED controller.");
const SONOS_FIELDS: &[FieldSpec] = device_group!(SONOS_ITEMS, "One entry per speaker.");
const MEROSS_FIELDS: &[FieldSpec] = device_group!(MEROSS_ITEMS, "One entry per Meross device.");
const SONOFF_FIELDS: &[FieldSpec] = device_group!(SONOFF_ITEMS, "One entry per Sonoff device in DIY mode.");
const TUYA_FIELDS: &[FieldSpec] = device_group!(TUYA_ITEMS, "One entry per plug or switch.");
const BAMBU_FIELDS: &[FieldSpec] = device_group!(
    BAMBU_ITEMS,
    "One entry per printer, with LAN mode turned on. When you add a printer, the hub saves the certificate it shows and from then on connects only to a printer showing that certificate."
);
const APPLETV_FIELDS: &[FieldSpec] = device_group!(APPLETV_ITEMS, "One entry per Apple TV.");
const CAST_FIELDS: &[FieldSpec] = device_group!(CAST_ITEMS, "One entry per speaker or screen.");
const TV_FIELDS: &[FieldSpec] = device_group!(TV_ITEMS, "One entry per TV.");
const FRIGATE_FIELDS: &[FieldSpec] = device_group!(FRIGATE_ITEMS, "One entry per recorder or camera.");
const SOLAR_FIELDS: &[FieldSpec] = device_group!(SOLAR_ITEMS, "One entry per inverter or meter.");
const EV_FIELDS: &[FieldSpec] = device_group!(EV_ITEMS, "One entry per OpenEVSE charger.");
const IRRIGATION_FIELDS: &[FieldSpec] = device_group!(IRRIGATION_ITEMS, "One entry per OpenSprinkler controller.");
const VACUUM_FIELDS: &[FieldSpec] = device_group!(VACUUM_ITEMS, "One entry per robot running Valetudo.");
const HVAC_FIELDS: &[FieldSpec] = device_group!(HVAC_ITEMS, "One entry per thermostat or air conditioner.");
const CAMERA_FIELDS: &[FieldSpec] = &[group(
    "devices",
    "Cameras",
    "One entry per ONVIF camera, each with its own name and sign-in. The media proxy must run on the hub's computer to carry the video.",
    CAMERA_ITEMS,
    MAX_DEVICES,
)];
const UPS_FIELDS: &[FieldSpec] = &[group(
    "servers",
    "UPS servers",
    "One entry per computer running Network UPS Tools.",
    UPS_ITEMS,
    MAX_DEVICES,
)];
const GOVEE_FIELDS: &[FieldSpec] = &[{
    let mut field = group(
        "lights",
        "Lights to ask directly",
        "Lights with LAN Control turned on are found on their own. Add one here only if it is not.",
        GOVEE_ITEMS,
        MAX_DEVICES,
    );
    field.required = false;
    field
}];
const WIZ_FIELDS: &[FieldSpec] = &[{
    let mut field = group(
        "lights",
        "Lights to ask directly",
        "Lights and plugs are found on their own. Add one here only if it is not.",
        WIZ_ITEMS,
        MAX_DEVICES,
    );
    field.required = false;
    field
}];
const LIFX_FIELDS: &[FieldSpec] = &[{
    let mut field = group(
        "lights",
        "Bulbs to ask directly",
        "Bulbs are found on their own. Add one here only if it is not.",
        LIFX_ITEMS,
        MAX_DEVICES,
    );
    field.required = false;
    field
}];

const UNIFI_FIELDS: &[FieldSpec] = &[
    host("Console address", "The UniFi console's address, for example 192.168.1.1."),
    port(443.0, "It is usually 443."),
    secret(
        "api_key",
        "API key",
        "Create one on the console under Settings, Control Plane, Integrations. Saved in the hub's vault.",
    )
    .required(),
];

const MEDIA_FIELDS: &[FieldSpec] = &[
    host("Server address", "The media server's address, for example 192.168.1.79."),
    port(80.0, "The port of its web control page."),
    secret(
        "token",
        "Access token",
        "Only if the server asks for one. With a token the hub uses a secure connection. Saved in the hub's vault.",
    ),
];

const CALENDAR_FIELDS: &[FieldSpec] = &[
    host("Server address", "The computer that serves the calendar, for example 192.168.1.81."),
    port(443.0, "It is usually 443."),
    text(
        "feed_path",
        "Calendar address on the server",
        "The part after the server, starting with /, like /calendars/home.ics.",
    )
    .required(),
    secret(
        "token",
        "Access token",
        "Only if the server asks for one. Saved in the hub's vault.",
    ),
];

const HUE_STEPS: &[StepSpec] = &[StepSpec {
    id: "press_link_button",
    title: "Press the link button",
    message: "Press the round button on top of the bridge, then select Continue.",
    physical: true,
}];

const LUTRON_STEPS: &[StepSpec] = &[StepSpec {
    id: "press_pairing_button",
    title: "Press the pairing button",
    message: "Press and release the small button on the back of the Smart Bridge, then select Continue within a minute.",
    physical: true,
}];

/// Where the bridge listens and which devices it shows in Apple Home.
const APPLE_HOME_FIELDS: &[FieldSpec] = &[
    port(
        APPLE_HOME_PORT as f64,
        "The network port the bridge listens on, usually 51826. Choose another, like 51827, when another program or a second hub on this computer already uses it.",
    ),
    FieldSpec::base(
        "listen_address",
        "Listen on",
        FieldKind::Host,
        "Leave empty to listen on every network connection of this computer, so your iPhone can reach it. To use only one, enter this computer's address on your home network, like 192.168.1.20.",
    )
    .ip_only(),
    {
        let mut field = group(
            "exclude",
            "Exclusions",
            "Leave out devices you already added to Apple Home another way.",
            &[text(
                "path",
                "Device or pattern",
                "Use /home/insteon/hall-switch for one switch or /home/hue/** for all Hue devices.",
            ).required()],
            crate::config::MAX_HOMEKIT_EXCLUSIONS as u32,
        );
        field.required = false;
        field
    },
    toggle(
        "allow_critical_control",
        "Allow direct control",
        "Allow Apple Home to operate garage doors, locks, alarms and valves directly without a second approval in Wrath.",
        false,
    ),
    toggle(
        "include_groups",
        "Include groups",
        "Show groups, such as all the lights in a room, alongside individual devices.",
        false,
    ),
];

const APPLE_HOME_STEPS: &[StepSpec] = &[StepSpec {
    id: "scan_code",
    title: "Add the hub in the Home app",
    message: "In the Home app, tap Add Accessory, then scan the code or type the numbers.",
    physical: false,
}];

/// Distinguish local and cloud offerings while respecting custom display names.
pub(crate) fn picker_name<'a>(id: &str, name: &'a str) -> &'a str {
    match (id, name) {
        ("govee-cloud", "Govee") => "Govee Cloud",
        _ => name,
    }
}

/// Every integration id the catalog lists, in display order.
///
/// The hub's own parts ([`hub_part_reason`]) are not integrations a person adds, so they are
/// not listed.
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

/// Why a hub part the hub starts like an integration is not in the catalog.
pub fn hub_part_reason(id: &str) -> Option<&'static str> {
    Some(match id {
        "discovery" => "Device discovery is part of the hub: it finds devices for the other integrations.",
        "setup" => "Guided setup is part of the hub: the app's own add screens do the same job.",
        "config" => "The home layout is part of the hub, changed from the app's rooms.",
        "backup" => "Backups are part of the hub, made with wrathd backup.",
        "diagnostics" => "Diagnostics are part of the hub and always watch the other integrations.",
        "health" => "Home health is part of the hub and checks batteries and devices that went quiet.",
        _ => return None,
    })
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
        reason: config_file_reason(id),
    };
    let (engine, fields, steps): (Engine, &'static [FieldSpec], &'static [StepSpec]) = match id {
        "alarm" => (Engine::Generic, household::ALARM, &[]),
        "energy" => (Engine::Generic, household::ENERGY, &[]),
        "notify" => (Engine::Generic, household::NOTIFY, &[]),
        "presence" => (Engine::Generic, household::PRESENCE, &[]),
        "weather" | "sun" => (Engine::Generic, LOCATION_FIELDS, &[]),
        "zwave" => (Engine::Generic, ZWAVE_FIELDS, &[]),
        "zigbee" => (Engine::Generic, ZIGBEE_FIELDS, &[]),
        "lifx" => (Engine::Generic, LIFX_FIELDS, &[]),
        "govee" => (Engine::Generic, GOVEE_FIELDS, &[]),
        "wiz" => (Engine::Generic, WIZ_FIELDS, &[]),
        "ble" => (Engine::Generic, &[], &[]),
        "insteon" => (Engine::Generic, INSTEON_FIELDS, &[]),
        "shelly" => (Engine::Generic, SHELLY_FIELDS, &[]),
        "tplink" => (Engine::Generic, TPLINK_FIELDS, &[]),
        "wled" => (Engine::Generic, WLED_FIELDS, &[]),
        "sonos" => (Engine::Generic, SONOS_FIELDS, &[]),
        "meross" => (Engine::Generic, MEROSS_FIELDS, &[]),
        "sonoff" => (Engine::Generic, SONOFF_FIELDS, &[]),
        "tuya" => (Engine::Generic, TUYA_FIELDS, &[]),
        "bambu" => (Engine::Generic, BAMBU_FIELDS, &[]),
        "camera" => (Engine::Generic, CAMERA_FIELDS, &[]),
        "ups" => (Engine::Generic, UPS_FIELDS, &[]),
        "appletv" => (Engine::Generic, APPLETV_FIELDS, &[]),
        "cast" => (Engine::Generic, CAST_FIELDS, &[]),
        "tv" => (Engine::Generic, TV_FIELDS, &[]),
        "frigate" => (Engine::Generic, FRIGATE_FIELDS, &[]),
        "solar" => (Engine::Generic, SOLAR_FIELDS, &[]),
        "ev" => (Engine::Generic, EV_FIELDS, &[]),
        "irrigation" => (Engine::Generic, IRRIGATION_FIELDS, &[]),
        "vacuum" => (Engine::Generic, VACUUM_FIELDS, &[]),
        "hvac" => (Engine::Generic, HVAC_FIELDS, &[]),
        "unifi" => (Engine::Generic, UNIFI_FIELDS, &[]),
        "media" => (Engine::Generic, MEDIA_FIELDS, &[]),
        "calendar" => (Engine::Generic, CALENDAR_FIELDS, &[]),
        "adaptive_lighting" => (Engine::Generic, ADAPTIVE_LIGHTING_FIELDS, &[]),
        "helpers" => (Engine::Generic, HELPERS_FIELDS, &[]),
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
        "lutron" => (Engine::LutronLink, LUTRON_FIELDS, LUTRON_STEPS),
        "homekit" => (Engine::AppleHome, APPLE_HOME_FIELDS, APPLE_HOME_STEPS),
        _ => (Engine::ConfigFile, &[], &[]),
    };
    spec.engine = engine;
    spec.fields = fields;
    spec.steps = steps;
    Some(spec)
}

/// Why an integration is set up in wrath.toml; empty for the ones the app adds.
fn config_file_reason(id: &str) -> &'static str {
    match id {
        "nest" => NEEDS_CLOUD_SIGN_IN_MESSAGE,
        "aladdin" => ALADDIN_SIGN_IN_MESSAGE,
        "http" => "Webhooks and web polling are built from your own rules for each address, so they are set up in the hub's wrath.toml file. Its guide shows how.",
        "voice" => "Voice control needs speech services and a list of what it may control, so it is set up in the hub's wrath.toml file. Its guide shows how.",
        "powercalc" => "Power estimates need a model for each device, so they are set up in the hub's wrath.toml file. Its guide shows how.",
        "scheduler" => "Schedules are made of your own times and days, so they are set up in the hub's wrath.toml file. Its guide shows how.",
        "room_presence" => "Room presence needs each Bluetooth scanner placed and measured in its room, so it is set up in the hub's wrath.toml file. Its guide shows how.",
        "federation" => "Linking hubs needs an access token from the other hub, so it is set up in the hub's wrath.toml file. Its guide shows how.",
        _ => "",
    }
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
        "calendar" => ("calendar", "other", "Events from a calendar feed on your network."),
        "camera" => ("camera", "security", "A camera that supports ONVIF."),
        "voice" => ("voice", "other", "Talk to the hub through a voice satellite."),
        "zigbee" => ("zigbee", "hubs", "Zigbee devices through Zigbee2MQTT."),
        "sonos" => ("sonos", "media", "Sonos speakers."),
        "tplink" => ("tplink", "lights", "TP-Link Kasa and Tapo plugs, switches and bulbs."),
        "wled" => ("wled", "lights", "Light strips running WLED."),
        "lifx" => ("lifx", "lights", "LIFX lights on your network. They are found on their own."),
        "appletv" => ("appletv", "media", "Apple TV."),
        "cast" => ("cast", "media", "Google Cast speakers and screens."),
        "unifi" => ("unifi", "security", "UniFi network and camera status."),
        "ble" => ("ble", "sensors", "Bluetooth temperature and humidity sensors, heard through ESPHome Bluetooth proxies."),
        "tv" => ("tv", "media", "Smart TVs from LG, Samsung, Sony, Hisense and Roku."),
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
        "govee" => ("govee", "lights", "Govee lights on your network. They are found on their own."),
        "wiz" => ("wiz", "lights", "WiZ lights on your network. They are found on their own."),
        "bambu" => ("bambu", "other", "Bambu Lab 3D printers."),
        "hvac" => ("hvac", "climate", "Thermostats, heat pumps and air conditioners."),
        "federation" => ("federation", "hubs", "Other Wrath hubs linked to this one."),
        "helpers" => ("helpers", "other", "On and off switches that live in the hub, for routines and scenes."),
        _ => return None,
    };
    Some(entry)
}

/// A problem with one field, answered as `422`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    /// `invalid_field` or `host_not_local`.
    pub code: &'static str,
    /// The app-facing field key; `devices.1.host` for a field of the second device.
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

    fn at(mut self, group: &str, index: usize) -> Self {
        self.field = format!("{group}.{index}.{}", self.field);
        self
    }
}

/// Checked values: non-secret values and secrets kept apart.
///
/// A group's items are an array under the group's key, each item an object of its
/// non-secret values with its `name` already turned into the item's id (see [`item_ids`]).
/// A secret inside an item is keyed `<group>.<id>.<field>`.
#[derive(Default, Clone)]
pub struct Validated {
    /// Non-secret values, keyed by field key.
    pub values: BTreeMap<String, Value>,
    /// Secrets that were sent, keyed by field key.
    pub secrets: BTreeMap<String, Zeroizing<String>>,
    /// Text that only feeds a secret ([`FieldSpec::feeds_secret`]), keyed like a secret.
    pub secret_inputs: BTreeMap<String, Zeroizing<String>>,
    /// Saved secrets that no longer apply to their item's settings ([`FieldSpec::only_when`]),
    /// keyed like a secret: they are dropped, never used with the new settings.
    pub dropped_secrets: BTreeSet<String>,
    /// The names people typed for a group's items, keyed `<group>.<id>`: each item's `name`
    /// in `values` is its id ([`item_ids`]), never shown; this is the name that is.
    pub names: BTreeMap<String, String>,
}

impl std::fmt::Debug for Validated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Validated")
            .field("values", &self.values)
            .field("secrets", &self.secrets.keys().collect::<Vec<_>>())
            .field("secret_inputs", &self.secret_inputs.keys().collect::<Vec<_>>())
            .field("dropped_secrets", &self.dropped_secrets)
            .field("names", &self.names)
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

    /// The items of a group.
    pub fn items(&self, key: &str) -> Vec<&serde_json::Map<String, Value>> {
        self.values
            .get(key)
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::as_object).collect())
            .unwrap_or_default()
    }
}

/// What checking a form needs besides the values.
#[derive(Debug, Clone, Copy)]
pub struct FormContext<'a> {
    /// Home-network ranges addresses must be in.
    pub local_cidrs: &'a [String],
    /// Serial ports the hub can see.
    pub serial_ports: &'a [String],
}

/// Longest accepted text value.
const MAX_TEXT_CHARS: usize = 256;
/// Longest accepted secret value.
const MAX_SECRET_BYTES: usize = 4096;
/// Longest accepted address.
const MAX_HOST_CHARS: usize = 253;
/// Turns a device name a person typed into the id the hub names the device by: `Kitchen
/// relay` becomes `kitchen-relay`, `客厅` a word with a code that keeps it unique (see
/// [`wrath_routines::rooms::name_id`]). `None` when the name is not usable (empty, invisible,
/// too long, on more than one line).
pub fn slug(name: &str) -> Option<String> {
    wrath_routines::rooms::check_name(name)
        .ok()
        .map(|name| wrath_routines::rooms::name_id(&name))
}

/// The message for two items whose typed names make the same id.
const CLOSE_NAME_MESSAGE: &str =
    "Give each device a name that differs by more than spaces and punctuation.";

/// Checks `submitted` against `spec`.
///
/// `current` holds the saved non-secret values (on a change, unsent fields keep them) and
/// `saved_secrets` the secret keys that already have a saved value, which a change may
/// leave out. Unknown keys are refused, so a request can never set a setting the form does
/// not show. One error is returned at a time, in field order.
pub fn validate_values(
    spec: &Spec,
    submitted: &FieldValues,
    current: &BTreeMap<String, Value>,
    saved_secrets: &BTreeSet<String>,
    ctx: &FormContext<'_>,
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
        if field.kind == FieldKind::Group {
            let items = match sent {
                Some(value) => value.clone(),
                None => current.get(field.key).cloned().unwrap_or(Value::Array(Vec::new())),
            };
            check_group(field, &items, current.get(field.key), saved_secrets, ctx, &mut out)?;
            continue;
        }
        check_field(field, sent, current.get(field.key), saved_secrets, ctx, field.key, &mut out)?;
    }
    check_needs(spec.fields, |key| key.to_string(), saved_secrets, &out).map_err(|field| FieldError::invalid(field, PASSWORD_NEEDS_USER_MESSAGE))?;
    household::check(spec.id, &mut out, current, saved_secrets, ctx)?;
    Ok(out)
}

/// The first field another field needs ([`FieldSpec::needs`]) left empty while that field has
/// a value, sent now or kept. `key_of` gives a field's value key.
fn check_needs(
    fields: &[FieldSpec],
    key_of: impl Fn(&str) -> String,
    saved_secrets: &BTreeSet<String>,
    checked: &Validated,
) -> Result<(), &'static str> {
    for field in fields {
        let Some(other) = field.needs else {
            continue;
        };
        let key = key_of(field.key);
        let given = checked.secrets.contains_key(&key)
            || checked.values.contains_key(&key)
            || (saved_secrets.contains(&key) && !checked.dropped_secrets.contains(&key));
        let other_key = key_of(other);
        let other_given = checked.values.get(&other_key).is_some_and(|value| !is_blank(value))
            || checked.secret_inputs.contains_key(&other_key);
        if given && !other_given {
            return Err(other);
        }
    }
    Ok(())
}

/// Checks one top-level or item field and stores it in `out` under `key`.
fn check_field(
    field: &FieldSpec,
    sent: Option<&Value>,
    saved: Option<&Value>,
    saved_secrets: &BTreeSet<String>,
    ctx: &FormContext<'_>,
    key: &str,
    out: &mut Validated,
) -> Result<(), FieldError> {
    match (sent, field.kind) {
        (Some(value), FieldKind::Secret) => {
            out.secrets.insert(key.to_string(), check_secret(field, value)?);
            Ok(())
        }
        (None, FieldKind::Secret) => {
            if field.required && !saved_secrets.contains(key) {
                return Err(missing(field));
            }
            Ok(())
        }
        (Some(value), FieldKind::Text) if field.feeds_secret => {
            let text = check_value(field, value, ctx)?;
            if let Some(text) = text.as_str().filter(|text| !text.is_empty()) {
                out.secret_inputs.insert(key.to_string(), Zeroizing::new(text.to_string()));
            }
            Ok(())
        }
        (None, FieldKind::Text) if field.feeds_secret => Ok(()),
        (Some(value), _) => {
            let checked = check_value(field, value, ctx)?;
            out.values.insert(key.to_string(), checked);
            Ok(())
        }
        (None, _) => {
            let value = match saved {
                Some(saved) => saved.clone(),
                None if field.required => return Err(missing(field)),
                None => match field.form_field_with(ctx.serial_ports).default {
                    Some(default) => default,
                    None => return Ok(()),
                },
            };
            out.values.insert(key.to_string(), value);
            Ok(())
        }
    }
}

/// Key an item of a list may carry besides its form's fields: the id the hub keeps it by, as
/// the settings gave it. It is never a setting; it only says which saved device this is.
pub const ITEM_ID_KEY: &str = "id";

/// The ids the items of a list are kept by, for items with the names `typed` (and the ids
/// `sent_ids` the settings gave them, if any), given the `saved` items as `(id, name)`.
///
/// The id names the device's path, its adapter and its saved secrets, so it never changes
/// while the device stays in the list: a device renamed in place keeps it, because the app
/// and the command line send each listed device back with the id its settings gave it. An
/// item is the saved device whose id it carries, else the saved device with the same name.
/// Anything else is a new device, with an id made from its name ([`slug`]) that no other
/// item of the list has, so a device taken off and a different one added is a new device.
pub fn item_ids(typed: &[String], sent_ids: &[Option<String>], saved: &[(String, String)]) -> Vec<String> {
    let key = |name: &str| wrath_routines::rooms::name_id(name);
    let mut claimed: BTreeSet<&str> = BTreeSet::new();
    let mut ids: Vec<Option<String>> = vec![None; typed.len()];
    for (slot, sent) in ids.iter_mut().zip(sent_ids) {
        if let Some((id, _)) = sent.as_deref().and_then(|sent| saved.iter().find(|(id, _)| id == sent)) {
            if claimed.insert(id) {
                *slot = Some(id.clone());
            }
        }
    }
    for (slot, name) in ids.iter_mut().zip(typed) {
        if slot.is_some() {
            continue;
        }
        let same = saved.iter().find(|(id, was)| {
            !claimed.contains(id.as_str()) && (key(was) == key(name) || *id == key(name))
        });
        if let Some((id, _)) = same {
            claimed.insert(id);
            *slot = Some(id.clone());
        }
    }
    let mut taken: BTreeSet<String> = ids.iter().flatten().cloned().collect();
    ids.into_iter()
        .zip(typed)
        .map(|(id, name)| {
            id.unwrap_or_else(|| {
                let base = key(name);
                let mut id = base.clone();
                let mut number = 2;
                while taken.contains(&id) {
                    id = format!("{base}-{number}");
                    number += 1;
                }
                taken.insert(id.clone());
                id
            })
        })
        .collect()
}

/// The saved items of a list as `(id, name)`: the id the settings give each, or for settings
/// written before ids were given, the one its name makes.
fn saved_items(saved: Option<&Value>) -> Vec<(String, String)> {
    saved
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let name = item.get("name").and_then(Value::as_str)?.to_string();
                    let id = item
                        .get(ITEM_ID_KEY)
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| wrath_routines::rooms::name_id(&name));
                    Some((id, name))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Checks a group's items: each item against the group's sub-form, names unique.
fn check_group(
    group: &FieldSpec,
    items: &Value,
    saved: Option<&Value>,
    saved_secrets: &BTreeSet<String>,
    ctx: &FormContext<'_>,
    out: &mut Validated,
) -> Result<(), FieldError> {
    let Some(items) = items.as_array() else {
        return Err(FieldError::invalid(group.key, "Add the devices as a list."));
    };
    if items.is_empty() && group.required {
        return Err(FieldError::invalid(group.key, "Add at least one device."));
    }
    if items.len() > group.max_items as usize {
        let unit = if group.key == "exclude" { "exclusions" } else { "devices" };
        return Err(FieldError::invalid(
            group.key,
            format!("This form takes at most {} {unit}.", group.max_items),
        ));
    }
    let named = group.items.iter().any(|item| item.key == "name");
    let mut objects = Vec::with_capacity(items.len());
    for (index, raw) in items.iter().enumerate() {
        let Some(item) = raw.as_object() else {
            return Err(FieldError::invalid(group.key, "Fill in each device's details."));
        };
        let known = |key: &str| group.items.iter().any(|f| f.key == key) || (named && key == ITEM_ID_KEY);
        if let Some(unknown) = item.keys().find(|key| !known(key)) {
            return Err(FieldError::invalid(
                unknown,
                "That setting is not part of this form. Update the app and try again.",
            )
            .at(group.key, index));
        }
        objects.push(item);
    }
    // Names first, all of them, so each item's id can be told from the whole list.
    let mut typed_names = Vec::new();
    if named {
        // A name the device already had is not the one to blame for a clash: the one just
        // typed is, wherever it sits in the list.
        let kept = saved_items(saved);
        // The item had this name before: found by the id it was sent with, else by its place.
        let unchanged = |index: usize, typed: &str| {
            let sent_id = objects[index].get(ITEM_ID_KEY).and_then(Value::as_str);
            match sent_id {
                Some(id) => kept.iter().any(|(kept_id, name)| kept_id == id && name == typed),
                None => kept.get(index).is_some_and(|(_, name)| name == typed),
            }
        };
        // Two names are one name when they look the same (one Unicode form, any case), and too
        // close when only spaces and punctuation tell them apart; an accent makes another name.
        let mut seen: Vec<(usize, String)> = Vec::new();
        for (index, item) in objects.iter().enumerate() {
            let raw_name = item.get("name").and_then(Value::as_str).unwrap_or_default();
            let typed = wrath_routines::rooms::check_name(raw_name)
                .map_err(|problem| FieldError::invalid("name", problem.message("device")).at(group.key, index))?;
            let letters = wrath_routines::same_name::letters_key(&typed);
            let clash = seen.iter().find(|(_, earlier)| {
                wrath_routines::same_name::same(earlier, &typed)
                    || (!letters.is_empty() && wrath_routines::same_name::letters_key(earlier) == letters)
            });
            if let Some((earlier_at, earlier)) = clash.cloned() {
                let same = wrath_routines::same_name::same(&earlier, &typed);
                let blamed = if unchanged(index, &typed) && !unchanged(earlier_at, &earlier) { earlier_at } else { index };
                // The name may be taken by a device that shows under a name a person gave it:
                // say which one of the list has it, as the settings number it.
                let (other_at, other) = if blamed == index { (earlier_at, earlier) } else { (index, typed) };
                let message = format!(
                    "{} Number {} in this list is called {other} here, also when it shows under a name you gave it.",
                    if same { DUPLICATE_NAME_MESSAGE } else { CLOSE_NAME_MESSAGE },
                    other_at + 1
                );
                return Err(FieldError::invalid("name", message).at(group.key, blamed));
            }
            seen.push((index, typed.clone()));
            typed_names.push(typed);
        }
    }
    let sent_ids: Vec<Option<String>> = objects
        .iter()
        .map(|item| item.get(ITEM_ID_KEY).and_then(Value::as_str).map(str::to_string))
        .collect();
    let ids = item_ids(&typed_names, &sent_ids, &saved_items(saved));
    let mut checked_items = Vec::with_capacity(items.len());
    for (index, item) in objects.into_iter().enumerate() {
        let name = if named {
            let id = ids[index].clone();
            out.names.insert(format!("{}.{id}", group.key), typed_names[index].clone());
            Some(id)
        } else {
            None
        };
        let mut checked = Validated::default();
        for field in group.items {
            if field.key == "name" {
                continue;
            }
            let item_key = match &name {
                Some(name) => format!("{}.{name}.{}", group.key, field.key),
                None => format!("{}.{index}.{}", group.key, field.key),
            };
            let sent = item.get(field.key).filter(|value| !is_blank(value));
            if !applies(field, group, item) {
                if sent.is_some() {
                    return Err(FieldError::invalid(field.key, not_for_this_type(field, group))
                        .at(group.key, index));
                }
                if saved_secrets.contains(&item_key) {
                    out.dropped_secrets.insert(item_key);
                }
                continue;
            }
            check_field(field, sent, None, saved_secrets, ctx, &item_key, &mut checked)
                .map_err(|err| FieldError { field: field.key.to_string(), ..err }.at(group.key, index))?;
            if group.key == "exclude" && field.key == "path" {
                wrath_core::PathGlob::new(checked.str(&item_key).unwrap_or_default()).map_err(|_| {
                    FieldError::invalid(field.key, "Start with / and use a format like /home/lamp or /home/hue/**.")
                        .at(group.key, index)
                })?;
            }
        }
        check_secret_users(group, &name, index, &checked)?;
        let key_of = |field: &str| match &name {
            Some(name) => format!("{}.{name}.{field}", group.key),
            None => format!("{}.{index}.{field}", group.key),
        };
        check_needs(group.items, key_of, saved_secrets, &checked)
            .map_err(|field| FieldError::invalid(field, PASSWORD_NEEDS_USER_MESSAGE).at(group.key, index))?;
        let mut object = serde_json::Map::new();
        if let Some(name) = &name {
            object.insert("name".into(), Value::from(name.clone()));
        }
        let prefix = match &name {
            Some(name) => format!("{}.{name}.", group.key),
            None => format!("{}.{index}.", group.key),
        };
        for (key, value) in checked.values {
            if let Some(field) = key.strip_prefix(&prefix) {
                object.insert(field.to_string(), value);
            }
        }
        out.secrets.extend(checked.secrets);
        out.secret_inputs.extend(checked.secret_inputs);
        checked_items.push(Value::Object(object));
    }
    out.values.insert(group.key.to_string(), Value::Array(checked_items));
    Ok(())
}

/// Whether `field` applies to `item` with the option its select has now ([`FieldSpec::only_when`]).
pub fn applies(field: &FieldSpec, group: &FieldSpec, item: &serde_json::Map<String, Value>) -> bool {
    let Some((select, option)) = field.only_when else {
        return true;
    };
    let chosen = item
        .get(select)
        .and_then(Value::as_str)
        .filter(|chosen| !chosen.trim().is_empty())
        .or_else(|| {
            group
                .items
                .iter()
                .find(|item| item.key == select)
                .and_then(|select| select.options.first())
                .map(|(value, _)| *value)
        });
    chosen == Some(option)
}

/// Why a field that only applies to another type must be left empty.
fn not_for_this_type(field: &FieldSpec, group: &FieldSpec) -> String {
    let option_label = field.only_when.and_then(|(select, option)| {
        group
            .items
            .iter()
            .find(|item| item.key == select)
            .and_then(|select| select.options.iter().find(|(value, _)| *value == option))
            .map(|(_, label)| *label)
    });
    match option_label {
        Some(label) => format!("Leave the {} empty: it is only for the {label} type.", in_sentence(field.label)),
        None => format!("Leave the {} empty for this type.", in_sentence(field.label)),
    }
}

/// A secret sealed with its user name needs both, sent together.
fn check_secret_users(
    group: &FieldSpec,
    name: &Option<String>,
    index: usize,
    checked: &Validated,
) -> Result<(), FieldError> {
    let key_of = |field: &str| match name {
        Some(name) => format!("{}.{name}.{field}", group.key),
        None => format!("{}.{index}.{field}", group.key),
    };
    for field in group.items {
        let Seal::WithUser(user) = field.seal else {
            continue;
        };
        let has_secret = checked.secrets.contains_key(&key_of(field.key));
        let has_user = checked.secret_inputs.contains_key(&key_of(user));
        let user_label = group
            .items
            .iter()
            .find(|item| item.key == user)
            .map_or("user name", |item| item.label);
        // The pair is sealed as one value, so a change of either needs both.
        match (has_user, has_secret) {
            (true, false) => {
                return Err(FieldError::invalid(
                    field.key,
                    format!(
                        "Enter the {} too: the {} is kept sealed with it, so they are saved together.",
                        in_sentence(field.label),
                        in_sentence(user_label)
                    ),
                )
                .at(group.key, index));
            }
            (false, true) => {
                return Err(FieldError::invalid(
                    user,
                    format!("Enter the {} too.", in_sentence(user_label)),
                )
                .at(group.key, index));
            }
            _ => {}
        }
    }
    Ok(())
}

/// A field's label inside a sentence: "User name" reads "user name", but a name with its
/// own capitals, like "TP-Link account email", keeps them.
pub(crate) fn in_sentence(label: &str) -> String {
    let first_word = label.split(' ').next().unwrap_or_default();
    if first_word.chars().filter(|c| c.is_uppercase()).count() > 1 {
        return label.to_string();
    }
    let mut chars = label.chars();
    chars
        .next()
        .map(|first| first.to_lowercase().chain(chars).collect())
        .unwrap_or_default()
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
        FieldKind::Select if field.serial_ports => {
            "Choose the serial port the device is plugged into.".to_string()
        }
        _ => format!("Enter the {}.", in_sentence(field.label)),
    };
    FieldError::invalid(field.key, message)
}

fn check_value(field: &FieldSpec, value: &Value, ctx: &FormContext<'_>) -> Result<Value, FieldError> {
    match field.kind {
        FieldKind::Text => {
            let text = value
                .as_str()
                .ok_or_else(|| FieldError::invalid(field.key, format!("Enter the {} as text.", in_sentence(field.label))))?
                .trim();
            if text.chars().count() > MAX_TEXT_CHARS || text.chars().any(char::is_control) {
                return Err(FieldError::invalid(
                    field.key,
                    format!("The {} is too long or has characters the hub can't use.", in_sentence(field.label)),
                ));
            }
            Ok(Value::from(text))
        }
        FieldKind::Host => {
            let raw = value
                .as_str()
                .ok_or_else(|| FieldError::invalid(field.key, HOST_NOT_LOCAL_MESSAGE))?;
            check_host(field, raw, ctx.local_cidrs).map(Value::from)
        }
        FieldKind::Number => {
            let number = match value {
                Value::Number(number) => number.as_f64(),
                Value::String(text) => text.trim().parse::<f64>().ok(),
                _ => None,
            }
            .filter(|number| number.is_finite())
            .ok_or_else(|| FieldError::invalid(field.key, format!("Enter the {} as a number.", in_sentence(field.label))))?;
            if let Some((min, max)) = field.range {
                if !(min..=max).contains(&number) {
                    return Err(FieldError::invalid(
                        field.key,
                        format!(
                            "Enter a {} between {} and {}.",
                            in_sentence(field.label),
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
            _ => Err(FieldError::invalid(field.key, format!("Turn {} on or off.", in_sentence(field.label)))),
        },
        FieldKind::Select => {
            let chosen = value.as_str().unwrap_or_default();
            let allowed = if field.serial_ports {
                ctx.serial_ports.iter().any(|port| port == chosen)
            } else {
                field.options.iter().any(|(option, _)| *option == chosen)
            };
            if allowed {
                Ok(Value::from(chosen))
            } else if field.serial_ports {
                Err(FieldError::invalid(
                    field.key,
                    "The hub can't see that serial port. Check the device is plugged in, then choose it again.",
                ))
            } else {
                Err(FieldError::invalid(
                    field.key,
                    format!("Choose one of the options for {}.", in_sentence(field.label)),
                ))
            }
        }
        FieldKind::Secret => Err(FieldError::invalid(field.key, "This field takes a secret.")),
        FieldKind::Group => Err(FieldError::invalid(field.key, "Add the devices as a list.")),
    }
}

fn check_secret(field: &FieldSpec, value: &Value) -> Result<Zeroizing<String>, FieldError> {
    let Some(text) = value.as_str() else {
        return Err(FieldError::invalid(
            field.key,
            format!("Enter the {} as text.", in_sentence(field.label)),
        ));
    };
    let text = text.trim();
    if text.len() > MAX_SECRET_BYTES || text.chars().any(char::is_control) {
        return Err(FieldError::invalid(
            field.key,
            format!("The {} is too long or has characters the hub can't use.", in_sentence(field.label)),
        ));
    }
    if field.key == "pin" && wrath_adapter_alarm::PinInput::new(text).is_err() {
        return Err(FieldError::invalid(field.key, "Enter 4 to 32 characters without spaces."));
    }
    if field.key == "webhook_secret" && text.len() < wrath_adapter_presence::WebhookSecret::MIN_LEN {
        return Err(FieldError::invalid(field.key, "Enter a signing key of at least 32 bytes."));
    }
    if field.key == "setup_code" {
        // Taken as printed on the accessory (`482-91-375`) or as typed without the dashes.
        let code = setup_code(text).ok_or_else(|| {
            FieldError::invalid(field.key, "Enter the 8-digit setup code, like 482-91-375 or 48291375.")
        })?;
        // A sample code from the documentation, or one digit repeated, is never an accessory's.
        if wrath_adapter_setup::flows::is_sample_setup_code(&code) {
            return Err(FieldError::invalid(field.key, SAMPLE_SETUP_CODE_MESSAGE));
        }
        return Ok(Zeroizing::new(code));
    }
    // Checked now, with the rule the Bambu Lab integration reads it by, so a code no printer has
    // is never saved (it would only fail when the printer is reached).
    if field.key == "access_code" && wrath_adapter_bambu::AccessCode::new(text).is_err() {
        return Err(FieldError::invalid(field.key, BAMBU_ACCESS_CODE_MESSAGE));
    }
    // Checked now, with the rule the Tuya integration reads it by, so a key it cannot use is
    // never saved.
    if field.key == "local_key" && wrath_adapter_tuya::session::parse_local_key(text).is_none() {
        return Err(FieldError::invalid(field.key, TUYA_LOCAL_KEY_MESSAGE));
    }
    Ok(Zeroizing::new(text.to_string()))
}

/// Shown for a Bambu Lab access code no printer has.
pub const BAMBU_ACCESS_CODE_MESSAGE: &str = "Enter the access code as the printer shows it under \
     Network: 8 letters and numbers.";

/// Shown for a setup code no accessory has.
pub const SAMPLE_SETUP_CODE_MESSAGE: &str = "That is a sample code from the documentation, not one an \
     accessory has. Enter the setup code printed on the accessory or its box.";

/// Shown for a Tuya local key the integration could not use.
const TUYA_LOCAL_KEY_MESSAGE: &str =
    "Enter the 16-character local key, exactly as the Tuya developer site shows it.";

/// A setup code as `XXX-XX-XXX`, from eight digits typed with the dashes, without them or
/// with spaces between the groups (strength is checked again by the guided setup).
fn setup_code(typed: &str) -> Option<String> {
    let digits: String = typed.chars().filter(|c| !matches!(c, '-' | ' ')).collect();
    let grouped = typed.trim().split(['-', ' ']).map(str::len).collect::<Vec<_>>();
    let shape_ok = grouped == [8] || grouped == [3, 2, 3];
    (shape_ok && digits.len() == 8 && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| format!("{}-{}-{}", &digits[..3], &digits[3..5], &digits[5..]))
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
            "Enter the IP address, like 192.168.1.60.",
        ));
    }
    let not_local = || FieldError {
        code: "host_not_local",
        field: field.key.to_string(),
        message: HOST_NOT_LOCAL_MESSAGE.to_string(),
    };
    if wrath_adapter_setup::is_metadata_host(value) {
        return Err(not_local());
    }
    match ip {
        Some(ip) => {
            if ip.is_unspecified() || ip.is_multicast() || !wrath_adapter_vault::network::ip_in_cidrs(ip, local_cidrs) {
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

/// [`pinned_cidrs`] for several hosts, without repeats.
fn pinned_all<'a>(hosts: impl IntoIterator<Item = &'a str>, local_cidrs: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for host in hosts {
        for cidr in pinned_cidrs(host, local_cidrs) {
            if !out.contains(&cidr) {
                out.push(cidr);
            }
        }
    }
    out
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
    /// Both wildcards appear blank in the form. Keep the saved family on edits.
    pub current_homekit_ip: Option<IpAddr>,
    /// `true` under `safety_profile = side_by_side_readonly`.
    pub watch_only: bool,
}

/// The TOML key the section lives under in wrath.toml.
pub fn section_key(id: &str) -> &str {
    match id {
        "homekit_controller" => "homekit_controllers",
        other => other,
    }
}

/// Name of the adapter a device of a per-device integration runs as (`shelly-kitchen`).
pub fn device_adapter_name(id: &str, slug: &str) -> String {
    format!("{}-{slug}", id.replace('_', "-"))
}

/// Section-level adapter name of an integration whose devices share one adapter.
fn shared_adapter_name(id: &str) -> Option<&'static str> {
    Some(match id {
        "alarm" => "alarm",
        "presence" => "presence",
        "notify" => "notify",
        "sonos" => "sonos",
        "appletv" => "appletv",
        "cast" => "cast",
        "tv" => "tv",
        "unifi" => "unifi",
        "media" => "media",
        "calendar" => "calendar",
        "ups" => "ups",
        "lifx" => "lifx",
        "govee" => "govee",
        "wiz" => "wiz",
        "ble" => "ble",
        _ => return None,
    })
}

/// Integrations with one adapter per device.
/// Integrations that run one Adapter per device, named by [`device_adapter_name`].
pub fn runs_one_adapter_per_device(id: &str) -> bool {
    per_device(id) || id == "camera"
}

fn per_device(id: &str) -> bool {
    matches!(
        id,
        "shelly" | "tplink" | "wled" | "meross" | "sonoff" | "tuya" | "bambu" | "frigate" | "solar"
            | "ev" | "irrigation" | "vacuum" | "hvac"
    )
}

/// Secret fields the hub resolves itself (`secret://adapters/<scope>/<name>` handles):
/// everything else is a flat handle the adapter's egress broker resolves.
fn hub_resolved_secret(id: &str, field: &str) -> bool {
    matches!((id, field), ("zigbee", "password") | ("camera", "password"))
}

/// Where a typed secret is sealed: the vault owner, the secret's name and the handle the
/// section refers to it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretTarget {
    /// Principal the secret is sealed under.
    pub owner: String,
    /// Secret name.
    pub name: String,
    /// `secret://...` handle written in the section.
    pub handle: String,
}

/// Where the secret at value key `key` (`password`, or `devices.kitchen.password`) of `id`
/// is sealed. A flat handle is sealed under the principal of the adapter that uses it,
/// because that is where its egress broker looks it up.
pub fn secret_target(id: &str, key: &str) -> Option<SecretTarget> {
    let mut parts = key.splitn(3, '.');
    let first = parts.next()?;
    let item = parts.next();
    let field = parts.next().unwrap_or(first);
    if hub_resolved_secret(id, field) {
        // Each camera runs as its own adapter and keeps its sign-in in its own place, so one
        // camera's password can never be read for another camera's address.
        let scope = match (id, item) {
            ("camera", Some(item)) => device_adapter_name(id, item),
            ("camera", None) => wrath_adapter_camera::adapter::ADAPTER_NAME.to_string(),
            (other, _) => other.replace('_', "-"),
        };
        let name = format!("{id}.app.{field}");
        return Some(SecretTarget {
            owner: format!("/adapters/{scope}"),
            handle: format!("secret://adapters/{scope}/{name}"),
            name,
        });
    }
    // Names are unique across the hub, so a removed device's secret is never shared with
    // one that stays.
    let (adapter, name) = match item {
        Some(item) if per_device(id) => (device_adapter_name(id, item), format!("{id}-{item}-{field}")),
        Some(item) => (shared_adapter_name(id)?.to_string(), format!("{id}-{item}-{field}")),
        None => (shared_adapter_name(id)?.to_string(), format!("{id}-{field}")),
    };
    wrath_adapter_vault::is_valid_secret_name(&name).then(|| SecretTarget {
        owner: format!("/adapters/{adapter}"),
        handle: format!("secret://{name}"),
        name,
    })
}

/// The value sealed for the secret at `key`: as typed, joined with its user name, or
/// digested, as the integration expects it.
pub fn secret_value(spec: &Spec, key: &str, values: &Validated) -> Option<Zeroizing<String>> {
    let typed = values.secrets.get(key)?;
    let field = spec.field_at(key)?;
    Some(match field.seal {
        Seal::Plain => typed.clone(),
        Seal::Md5Hex => Zeroizing::new(wrath_adapter_irrigation::md5::md5_hex(typed.as_bytes())),
        Seal::WithUser(user) => {
            let user_key = match key.rsplit_once('.') {
                Some((stem, _)) => format!("{stem}.{user}"),
                None => user.to_string(),
            };
            let user = values.secret_inputs.get(&user_key)?;
            Zeroizing::new(
                serde_json::json!({"username": user.as_str(), "password": typed.as_str()}).to_string(),
            )
        }
    })
}

/// Whether the secret at value key `key` still belongs to an item of `values` (a device
/// removed from a group takes its secrets with it, and a secret saved for settings the item
/// no longer has is dropped).
pub fn secret_in_use(key: &str, values: &Validated) -> bool {
    if values.dropped_secrets.contains(key) {
        return false;
    }
    let mut parts = key.splitn(3, '.');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(group), Some(item), Some(field)) => values.items(group).iter().any(|entry| {
            entry.get("name").and_then(Value::as_str) == Some(item)
                // A TV's pairing is only good for the brand that issued it.
                && (field != TV_PAIRING_SLOT || entry.get("brand").and_then(Value::as_str) == Some(TV_PAIRED_BRAND))
        }),
        _ => true,
    }
}

/// The address a secret is for: its device's, or the integration's.
pub fn secret_host(key: &str, values: &Validated) -> Option<String> {
    let mut parts = key.splitn(3, '.');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(group), Some(item), Some(_)) => values
            .items(group)
            .iter()
            .find(|entry| entry.get("name").and_then(Value::as_str) == Some(item))
            .and_then(|entry| entry.get("host").and_then(Value::as_str))
            .map(str::to_string),
        _ => values.str("host").map(str::to_string),
    }
}

/// Builds the exact section a person would write, from checked values and saved-secret
/// handles (value key -> `secret://...`). The hub then writes it as the managed file.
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
        table.insert("allowed_cidrs".into(), strings(pinned_cidrs(&host, ctx.local_cidrs)));
    };
    let put_str = |table: &mut toml::Table, key: &str, value: String| {
        table.insert(key.into(), toml::Value::String(value));
    };
    let handle = |key: &str| handles.get(key).cloned();
    match id {
        "alarm" | "energy" | "notify" | "presence" => return household::section(id, values, handles, enabled),
        "weather" | "sun" => {
            if id == "weather" {
                put_str(&mut table, "provider", "metno".into());
            }
            table.insert("latitude".into(), toml::Value::Float(values.f64("latitude")?));
            table.insert("longitude".into(), toml::Value::Float(values.f64("longitude")?));
        }
        "lifx" | "govee" | "wiz" => {
            let lights = values.items("lights");
            let port = match id {
                "lifx" => 56700,
                "wiz" => wrath_adapter_wiz::WIZ_PORT,
                _ => 4003,
            };
            if !lights.is_empty() {
                let targets: Vec<String> = lights
                    .iter()
                    .filter_map(|light| light.get("host").and_then(Value::as_str))
                    .map(|host| format!("{}:{port}", url_host(host)))
                    .collect();
                table.insert("static_targets".into(), strings(targets));
            }
            // A LIFX or WiZ light entered with a name is listed under it from the start.
            if id == "lifx" || id == "wiz" {
                let entered: Vec<toml::Value> = lights
                    .iter()
                    .filter_map(|light| {
                        let name = light.get("name")?.as_str()?;
                        let host = light.get("host")?.as_str()?;
                        let mut entry = toml::Table::new();
                        entry.insert("id".into(), toml::Value::String(name.to_string()));
                        entry.insert("target".into(), toml::Value::String(format!("{}:{port}", url_host(host))));
                        Some(toml::Value::Table(entry))
                    })
                    .collect();
                if !entered.is_empty() {
                    table.insert("lights".into(), toml::Value::Array(entered));
                }
            }
        }
        "ble" => {}
        "insteon" => {
            put_str(&mut table, "serial_port", values.str("serial_port")?.to_string());
        }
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
            if let Some(handle) = handle("pinned_ca") {
                put_str(&mut table, "pinned_ca_secret", handle);
            }
            pin(&mut table);
        }
        "lutron" => {
            put_str(&mut table, "host", host.clone());
            put_str(&mut table, "ca_cert_secret", handle("ca_cert")?);
            put_str(&mut table, "client_cert_secret", handle("client_cert")?);
            put_str(&mut table, "client_key_secret", handle("client_key")?);
            table.insert("friendly_paths".into(), toml::Value::Boolean(true));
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
            let ip = match values.str("listen_address").filter(|address| !address.is_empty()) {
                Some(address) => address.parse::<IpAddr>().ok()?,
                None => ctx.current_homekit_ip
                    .filter(IpAddr::is_unspecified)
                    .unwrap_or(crate::config::DEFAULT_HOMEKIT_IP),
            };
            let bind = std::net::SocketAddr::new(ip, port.unwrap_or(APPLE_HOME_PORT));
            put_str(&mut table, "bind_addr", bind.to_string());
            let mut exclude = Vec::new();
            for item in values.items("exclude") {
                exclude.push(item.get("path")?.as_str()?.to_string());
            }
            table.insert("exclude".into(), strings(exclude));
            for key in ["include_groups", "allow_critical_control"] {
                table.insert(key.into(), toml::Value::Boolean(values.toggle(key)?));
            }
        }
        "unifi" => {
            put_str(&mut table, "name", "unifi".into());
            put_str(&mut table, "console_host", host.clone());
            table.insert("console_port".into(), toml::Value::Integer(i64::from(port?)));
            put_str(&mut table, "auth_kind", "api_key".into());
            table.insert("integration_api".into(), toml::Value::Boolean(true));
            put_str(&mut table, "secret_handle", handle("api_key")?);
            pin(&mut table);
        }
        "adaptive_lighting" => {
            put_str(&mut table, "name", id.replace('_', "-"));
            let mut zones = Vec::new();
            for room in values.items("rooms") {
                let id = room.get("name")?.as_str()?;
                let name = values.names.get(&format!("rooms.{id}"))?;
                let mut zone = toml::Table::new();
                put_str(&mut zone, "name", id.to_owned());
                zone.insert("rooms".into(), strings(vec![name.clone()]));
                zones.push(toml::Value::Table(zone));
            }
            table.insert("zones".into(), toml::Value::Array(zones));
        }
        "helpers" => {
            let switches: Vec<toml::Value> = values
                .items("switches")
                .iter()
                .filter_map(|switch| switch.get("name").and_then(Value::as_str))
                .map(|name| {
                    let mut entry = toml::Table::new();
                    entry.insert("path".into(), toml::Value::String(format!("{HELPERS_PREFIX}/{name}")));
                    // The switch is shown by the name the person typed, exactly.
                    let shown = values
                        .names
                        .get(&format!("switches.{name}"))
                        .cloned()
                        .unwrap_or_else(|| helper_switch_name(name));
                    entry.insert("name".into(), toml::Value::String(shown));
                    toml::Value::Table(entry)
                })
                .collect();
            if switches.is_empty() {
                return None;
            }
            table.insert("input_booleans".into(), toml::Value::Array(switches));
        }
        "media" | "calendar" => {
            let token = handle("token");
            let scheme = if token.is_some() { "https" } else { "http" };
            put_str(&mut table, "name", id.to_string());
            let origin = format!("{scheme}://{}:{}", url_host(&host), port?);
            if id == "media" {
                put_str(&mut table, "base_url", origin);
            } else {
                put_str(&mut table, "api_base_url", origin);
                put_str(&mut table, "feed_path", values.str("feed_path")?.to_string());
            }
            if let Some(token) = token {
                put_str(&mut table, "secret_handle", token);
            }
            pin(&mut table);
        }
        "ups" => {
            let servers = values.items("servers");
            let targets: Vec<String> = servers
                .iter()
                .filter_map(|server| {
                    let host = server.get("host")?.as_str()?;
                    let port = server.get("port").and_then(Value::as_u64).unwrap_or(3493);
                    Some(format!("{}:{port}", url_host(host)))
                })
                .collect();
            if targets.is_empty() {
                return None;
            }
            put_str(&mut table, "name", "ups".into());
            table.insert("targets".into(), strings(targets));
            table.insert(
                "allowed_cidrs".into(),
                strings(pinned_all(item_hosts(&servers), ctx.local_cidrs)),
            );
        }
        "sonos" | "appletv" | "cast" | "tv" => {
            let devices = values.items("devices");
            if devices.is_empty() {
                return None;
            }
            put_str(&mut table, "name", id.to_string());
            let mut entries = Vec::new();
            for device in &devices {
                let device_host = device.get("host")?.as_str()?.to_string();
                let mut entry = toml::Table::new();
                // Sonos speakers carry their own ID; the others are named by the person.
                let (id_value, name) = match id {
                    "sonos" => (device.get("speaker_id")?.as_str()?.to_string(), ""),
                    _ => {
                        let name = device.get("name")?.as_str()?;
                        (name.to_string(), name)
                    }
                };
                entry.insert("id".into(), toml::Value::String(id_value));
                entry.insert("host".into(), toml::Value::String(device_host));
                if id == "tv" {
                    entry.insert(
                        "dialect".into(),
                        toml::Value::String(device.get("brand")?.as_str()?.to_string()),
                    );
                    entry.insert("friendly_name".into(), toml::Value::String(name.to_string()));
                    // A Hisense TV is paired later, with the code on its screen. What the TV
                    // issues then is kept in a place of its own, not under the key a person
                    // types for a Sony TV, so no change to the settings takes it away.
                    let key = if device.get("brand").and_then(Value::as_str) == Some(TV_PAIRED_BRAND) {
                        let pairing = format!("devices.{name}.{TV_PAIRING_SLOT}");
                        handle(&pairing).or_else(|| secret_target(id, &pairing).map(|place| place.handle))
                    } else {
                        handle(&format!("devices.{name}.key"))
                    };
                    if let Some(key) = key {
                        entry.insert("secret_handle".into(), toml::Value::String(key));
                    }
                    if let Some(key) = handle(&format!("devices.{name}.tls")) {
                        entry.insert("tls_secret_handle".into(), toml::Value::String(key));
                        entry.insert("secure".into(), toml::Value::Boolean(true));
                    }
                }
                entries.push(toml::Value::Table(entry));
            }
            let list_key = match id {
                "sonos" => "speakers",
                "cast" => "receivers",
                "tv" => "televisions",
                _ => "devices",
            };
            table.insert(list_key.into(), toml::Value::Array(entries));
            table.insert(
                "allowed_cidrs".into(),
                strings(pinned_all(item_hosts(&devices), ctx.local_cidrs)),
            );
        }
        "camera" => {
            let devices = values.items("devices");
            if devices.is_empty() {
                return None;
            }
            let mut entries = Vec::new();
            for camera in &devices {
                entries.push(toml::Value::Table(camera_entry(camera, handles, ctx)?));
            }
            table.insert("cameras".into(), toml::Value::Array(entries));
        }
        id if per_device(id) => {
            let devices = values.items("devices");
            if devices.is_empty() {
                return None;
            }
            let mut entries = Vec::new();
            for device in &devices {
                entries.push(toml::Value::Table(device_entry(id, device, handles, ctx)?));
            }
            let list_key = match id {
                "bambu" => "printers",
                "frigate" => "sources",
                "ev" => "chargers",
                "irrigation" | "hvac" => "controllers",
                "vacuum" => "robots",
                _ => "devices",
            };
            table.insert(list_key.into(), toml::Value::Array(entries));
        }
        _ => return None,
    }
    Some(table)
}

/// Where the hub keeps the switches added with the Helpers form.
const HELPERS_PREFIX: &str = "/helpers";

/// The name a switch shows, from the word it is kept under: `guest-mode` is `Guest mode`.
fn helper_switch_name(slug: &str) -> String {
    let words = slug.replace('-', " ");
    let mut chars = words.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn strings(values: Vec<String>) -> toml::Value {
    toml::Value::Array(values.into_iter().map(toml::Value::String).collect())
}

fn item_hosts<'a>(items: &'a [&'a serde_json::Map<String, Value>]) -> impl Iterator<Item = &'a str> {
    items.iter().filter_map(|item| item.get("host").and_then(Value::as_str))
}

/// Port the camera form uses when none is given.
const CAMERA_DEFAULT_PORT: u64 = 80;

/// One camera's entry: its own adapter name, path, address and sign-in. The address it may
/// be reached on is pinned to its own host, and its password handle names its own place in
/// the vault, so nothing of one camera is ever used for another.
fn camera_entry(
    camera: &serde_json::Map<String, Value>,
    handles: &BTreeMap<String, String>,
    ctx: &SectionContext<'_>,
) -> Option<toml::Table> {
    let name = camera.get("name")?.as_str()?;
    let camera_host = camera.get("host")?.as_str()?;
    let port = item_port(camera).unwrap_or(CAMERA_DEFAULT_PORT);
    let adapter = device_adapter_name("camera", name);
    let text = |value: String| toml::Value::String(value);
    let mut entry = toml::Table::new();
    entry.insert("name".into(), text(adapter.clone()));
    entry.insert("path".into(), text(format!("/cameras/{name}")));
    entry.insert("source_id".into(), text(name.to_string()));
    entry.insert("proxy_base".into(), text("http://127.0.0.1:8081".into()));
    let password = handles.get(&format!("devices.{name}.password")).cloned();
    let scheme = if password.is_some() { "https" } else { "http" };
    // The usual port means the scheme's own (80, or 443 for a secure connection).
    let authority = if port == CAMERA_DEFAULT_PORT {
        url_host(camera_host)
    } else {
        format!("{}:{port}", url_host(camera_host))
    };
    entry.insert(
        "device_service_url".into(),
        text(format!("{scheme}://{authority}/onvif/device_service")),
    );
    if let (Some(user), Some(password)) = (
        camera.get("username").and_then(Value::as_str).filter(|u| !u.is_empty()),
        password,
    ) {
        entry.insert("username".into(), text(user.to_string()));
        entry.insert("password".into(), text(password));
        entry.insert("secret_handle".into(), text(format!("secret://{adapter}-credential")));
    }
    let mut cidrs = vec!["127.0.0.1/32".to_string()];
    cidrs.extend(pinned_cidrs(camera_host, ctx.local_cidrs));
    cidrs.dedup();
    entry.insert("allowed_cidrs".into(), strings(cidrs));
    Some(entry)
}

/// A group item's port, whether it was sent as `80` or `80.0`.
fn item_port(item: &serde_json::Map<String, Value>) -> Option<u64> {
    let port = item.get("port")?;
    port.as_u64()
        .or_else(|| port.as_f64().filter(|p| p.fract() == 0.0 && *p >= 1.0).map(|p| p as u64))
        .filter(|port| (1..=65535).contains(port))
}

/// One device's entry of a per-device integration.
fn device_entry(
    id: &str,
    device: &serde_json::Map<String, Value>,
    handles: &BTreeMap<String, String>,
    ctx: &SectionContext<'_>,
) -> Option<toml::Table> {
    let name = device.get("name")?.as_str()?;
    let get = |key: &str| device.get(key).and_then(Value::as_str).map(str::to_string);
    let secret = |field: &str| handles.get(&format!("devices.{name}.{field}")).cloned();
    let mut entry = toml::Table::new();
    let mut put = |key: &str, value: toml::Value| {
        entry.insert(key.into(), value);
    };
    let text = |value: String| toml::Value::String(value);
    put("name", text(device_adapter_name(id, name)));
    put("owned_prefix", text(format!("/{id}/{name}")));
    if id == "solar" && get("transport").as_deref() == Some("mqtt") {
        put("dialect", text(get("dialect")?));
        put("transport", text("mqtt".into()));
        put("topic", text(get("topic")?));
        return Some(entry);
    }
    let host = device.get("host")?.as_str()?;
    put("allowed_cidrs", strings(pinned_cidrs(host, ctx.local_cidrs)));
    let base = |scheme: &str| format!("{scheme}://{}", url_host(host));
    match id {
        "shelly" => {
            put("family", text(get("family")?));
            let password = secret("password");
            put(
                "device_base_url",
                text(base(if password.is_some() { "https" } else { "http" })),
            );
            put("initial_channels", toml::Value::Array(vec![toml::Value::Integer(0)]));
            if let Some(password) = password {
                put("secret_handle", text(password));
            }
        }
        "tplink" => {
            put("host", text(host.to_string()));
            put("transport", text(get("transport")?));
            // Saved before the form asked for it, a device is listed once it answers.
            if let Some(kind) = get("kind") {
                put("kind", text(kind));
            }
            if let Some(password) = secret("password") {
                put("secret_handle", text(password));
            }
        }
        "wled" => put("device_base_url", text(base("http"))),
        "vacuum" => put("device_base_url", text(base("http"))),
        "meross" => {
            put("host", text(host.to_string()));
            put("family", text(get("family")?));
            put("secret_handle", text(secret("key")?));
        }
        "sonoff" => {
            put("host", text(host.to_string()));
            put("device_id", text(get("device_id")?));
            put(
                "dimmer",
                toml::Value::Boolean(device.get("dimmer").and_then(Value::as_bool).unwrap_or(false)),
            );
            if let Some(key) = secret("key") {
                put("sealed", toml::Value::Boolean(true));
                put("secret_handle", text(key));
            }
        }
        "tuya" => {
            put("host", text(host.to_string()));
            put("device_id", text(get("device_id")?));
            put("version", text(get("version")?));
            put("secret_handle", text(secret("local_key")?));
            put("dp_map", text(TUYA_SWITCH_DP_MAP.to_string()));
        }
        "bambu" => {
            put("host", text(host.to_string()));
            put("serial", text(get("serial")?));
            put("access_code_handle", text(secret("access_code")?));
            // Bambu printers present a certificate from the maker's own authority, which the
            // hub has no copy of: the add flow saves the certificate the printer shows the first
            // time (`pinned_cert_sha256`, see `cert_pin`) and only that one is accepted after.
        }
        "frigate" => {
            put("host", text(host.to_string()));
            let backend = get("backend")?;
            // Each type has its own secret, so one saved for the other type is never used.
            if let Some(handle) = secret(frigate_secret_field(&backend)) {
                put("secret_handle", text(handle));
            }
            put("backend", text(backend));
        }
        "solar" => {
            put("host", text(host.to_string()));
            if let Some(port) = item_port(device) {
                put("port", toml::Value::Integer(port as i64));
            }
            let dialect = get("dialect")?;
            put("scheme", text(if dialect == "envoy" { "https" } else { "http" }.to_string()));
            put("dialect", text(dialect));
            if let Some(token) = secret("token") {
                put("secret_handle", text(token));
            }
        }
        "ev" => {
            put("host", text(host.to_string()));
            put("transport", text("openevse".to_string()));
            if let Some(password) = secret("password") {
                put("secret_handle", text(password));
            }
        }
        "irrigation" => {
            put("host", text(host.to_string()));
            put("secret_handle", text(secret("password")?));
        }
        "hvac" => {
            put("host", text(host.to_string()));
            put("kind", text(get("kind")?));
        }
        _ => return None,
    }
    Some(entry)
}

/// The form field that holds a Frigate source's secret for its type: a Frigate server's
/// access token, or a Reolink camera's sign-in.
fn frigate_secret_field(backend: &str) -> &'static str {
    if backend == "reolink" {
        "password"
    } else {
        "token"
    }
}

/// The data-point map the app gives a Tuya device: data point 1 switches it on and off.
pub const TUYA_SWITCH_DP_MAP: &str = r#"{"bindings": [{"dp": 1, "surface": "switch", "channel": 0}]}"#;

/// Renders a section as the managed file's contents.
///
/// `names` are the names devices were given, as typed, by `<group>.<id>` ([`Validated::names`]):
/// kept beside the section under [`crate::managed::NAMES_KEY`], since the section itself
/// only holds ids.
pub fn render_managed_file(id: &str, section: toml::Table, names: &BTreeMap<String, String>) -> String {
    let mut doc = toml::Table::new();
    let key = section_key(id).to_string();
    if id == "homekit_controller" {
        doc.insert(key, toml::Value::Array(vec![toml::Value::Table(section)]));
    } else {
        doc.insert(key, toml::Value::Table(section));
    }
    if !names.is_empty() {
        let names = names
            .iter()
            .map(|(key, name)| (key.clone(), toml::Value::String(name.clone())))
            .collect();
        doc.insert(crate::managed::NAMES_KEY.to_string(), toml::Value::Table(names));
    }
    let body = toml::to_string(&doc).unwrap_or_default();
    format!(
        "# Saved by the hub when this integration was set up from the Wrath app or the wrath\n\
         # command. Change it there, or remove this file and add the same section to wrath.toml\n\
         # to manage it there.\n{body}"
    )
}

/// Saved settings of an integration, for the settings screen.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SavedValues {
    pub enabled: bool,
    /// Non-secret values by field key; a group is an array of item objects.
    pub values: BTreeMap<String, Value>,
    /// Secret value key to whether a value is saved.
    pub secrets: BTreeMap<String, bool>,
    /// `secret://` handles the section refers to, by secret value key.
    pub handles: BTreeMap<String, String>,
}

/// The device name a per-device adapter name was made from (`shelly-kitchen` -> `kitchen`).
fn device_slug<'a>(id: &str, adapter_name: &'a str) -> &'a str {
    let prefix = format!("{}-", id.replace('_', "-"));
    adapter_name.strip_prefix(prefix.as_str()).unwrap_or(adapter_name)
}

/// Host of a URL.
fn url_host_of(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(|host| host.trim_matches(['[', ']']).to_string()))
}

/// The helpers the form does not make (numbers, choice lists, counters, timers, groups and
/// meters, written in wrath.toml), as read-only lists for the settings view: each by its name
/// with what it takes. Lists with nothing in them are left out.
pub fn helpers_beyond_the_form(config: &DaemonConfig) -> Vec<(String, Value)> {
    let Some(section) = config.helpers.as_ref() else {
        return Vec::new();
    };
    let number = |value: f64| format!("{value}");
    let mut lists: Vec<(String, Vec<Value>)> = vec![
        (
            "numbers".into(),
            section
                .input_numbers
                .iter()
                .map(|helper| {
                    let unit = helper.unit.as_deref().map(|unit| format!(" {unit}")).unwrap_or_default();
                    serde_json::json!({
                        "name": helper.name,
                        "range": format!("{} to {}{unit}, in steps of {}", number(helper.min), number(helper.max), number(helper.step)),
                    })
                })
                .collect(),
        ),
        (
            "choices".into(),
            section
                .input_selects
                .iter()
                .map(|helper| serde_json::json!({"name": helper.name, "options": helper.options.join(", ")}))
                .collect(),
        ),
        (
            "counters".into(),
            section
                .counters
                .iter()
                .map(|helper| {
                    let mut item = serde_json::json!({"name": helper.name, "step": helper.step});
                    if let (Some(min), Some(max)) = (helper.min, helper.max) {
                        item["range"] = Value::from(format!("{min} to {max}"));
                    }
                    item
                })
                .collect(),
        ),
        (
            "timers".into(),
            section
                .timers
                .iter()
                .map(|helper| {
                    let duration = std::time::Duration::try_from_secs_f64(helper.duration_secs).unwrap_or_default();
                    serde_json::json!({"name": helper.name, "duration": crate::integrations::human_duration(duration)})
                })
                .collect(),
        ),
        (
            "groups".into(),
            section
                .groups
                .iter()
                .map(|helper| {
                    let members = helper.members.len();
                    serde_json::json!({
                        "name": helper.name,
                        "kind": helper.kind,
                        "members": format!("{members} device{}", if members == 1 { "" } else { "s" }),
                    })
                })
                .collect(),
        ),
        (
            "meters".into(),
            section
                .utility_meters
                .iter()
                .map(|helper| serde_json::json!({"name": helper.name, "cycle": helper.cycle}))
                .collect(),
        ),
        (
            "aggregates".into(),
            section
                .aggregates
                .iter()
                .map(|helper| serde_json::json!({"name": helper.name}))
                .collect(),
        ),
    ];
    lists.retain(|(_, items)| !items.is_empty());
    lists.into_iter().map(|(key, items)| (key, Value::Array(items))).collect()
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
    fn split_target(target: &str) -> (String, Option<u16>) {
        match target.trim().rsplit_once(':') {
            Some((host, port)) => (
                host.trim_matches(['[', ']']).to_string(),
                port.parse().ok(),
            ),
            None => (target.trim().to_string(), None),
        }
    }
    let mut secrets: Vec<(String, Option<String>)> = Vec::new();
    let mut items: Vec<Value> = Vec::new();
    let enabled = match id {
        "alarm" | "energy" | "notify" | "presence" => household::settings(id, config, values, &mut secrets)?,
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
        "lifx" => {
            let section = config.lifx.as_ref()?;
            for light in &section.lights {
                items.push(serde_json::json!({"name": light.id, "host": split_target(&light.target).0}));
            }
            // Saved before lights were named: an address alone.
            for target in &section.static_targets {
                if !section.lights.iter().any(|light| &light.target == target) {
                    items.push(serde_json::json!({"host": split_target(target).0}));
                }
            }
            put(values, "lights", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "wiz" => {
            let section = config.wiz.as_ref()?;
            for light in &section.lights {
                items.push(serde_json::json!({"name": light.id, "host": split_target(&light.target).0}));
            }
            for target in &section.static_targets {
                if !section.lights.iter().any(|light| &light.target == target) {
                    items.push(serde_json::json!({"host": split_target(target).0}));
                }
            }
            put(values, "lights", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "govee" => {
            let section = config.govee.as_ref()?;
            for target in &section.static_targets {
                items.push(serde_json::json!({"host": split_target(target).0}));
            }
            put(values, "lights", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "ble" => config.ble.as_ref()?.enabled,
        "insteon" => {
            let section = config.insteon.as_ref()?;
            put(values, "serial_port", Value::from(section.serial_port.clone()));
            section.enabled
        }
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
            secrets.push(("token".into(), Some(section.token.clone()).filter(|t| !t.is_empty())));
            section.enabled
        }
        "hue" => {
            let section = config.hue.as_ref()?;
            host_port(values, &section.base_url, false);
            secrets.push((
                "application_key".into(),
                Some(section.application_key.clone()).filter(|t| !t.is_empty()),
            ));
            secrets.push(("pinned_ca".into(), section.pinned_ca_secret.clone()));
            section.enabled
        }
        "lutron" => {
            let section = config.lutron.as_ref()?;
            put(values, "host", Value::from(section.host.clone()));
            secrets.push(("ca_cert".into(), section.ca_cert_secret.clone()));
            secrets.push(("client_cert".into(), section.client_cert_secret.clone()));
            secrets.push(("client_key".into(), section.client_key_secret.clone()));
            section.enabled
        }
        "mqtt" => {
            let section = config.mqtt.as_ref()?;
            put(values, "host", Value::from(section.host.clone()));
            put(values, "port", Value::from(section.port));
            if let Some(username) = &section.username {
                put(values, "username", Value::from(username.clone()));
            }
            secrets.push(("password".into(), section.password.clone()));
            section.enabled
        }
        "zigbee" => {
            let section = config.zigbee.as_ref()?;
            put(values, "host", Value::from(section.host.clone()));
            put(values, "port", Value::from(section.port));
            if let Some(username) = &section.username {
                put(values, "username", Value::from(username.clone()));
            }
            secrets.push(("password".into(), section.password.clone()));
            section.enabled
        }
        "esphome" => {
            let section = config.esphome.as_ref()?;
            put(values, "host", Value::from(section.host.clone()));
            put(values, "port", Value::from(section.port));
            secrets.push(("encryption_key".into(), section.encryption_key.clone()));
            section.enabled
        }
        "homekit_controller" => {
            let all = config.all_homekit_controllers();
            let section = all.first()?;
            if let Some(target) = section.target {
                put(values, "host", Value::from(target.ip().to_string()));
                put(values, "port", Value::from(target.port()));
            }
            secrets.push(("setup_code".into(), section.setup_code.clone()));
            all.iter().any(|section| section.enabled)
        }
        "homekit" => {
            let section = config.homekit.as_ref()?;
            let paths = section.exclude.iter().map(|path| serde_json::json!({"path": path.trim()})).collect();
            put(values, "exclude", Value::Array(paths));
            put(values, "include_groups", Value::Bool(section.include_groups));
            put(values, "allow_critical_control", Value::Bool(section.allow_critical_control));
            put(values, "port", Value::from(section.bind_addr.port()));
            if !section.bind_addr.ip().is_unspecified() {
                put(values, "listen_address", Value::from(section.bind_addr.ip().to_string()));
            }
            section.enabled
        }
        "unifi" => {
            let section = config.unifi.as_ref()?;
            put(values, "host", Value::from(section.console_host.clone()));
            put(values, "port", Value::from(section.console_port));
            secrets.push(("api_key".into(), section.secret_handle.clone()));
            section.enabled
        }
        "media" => {
            let section = config.media.as_ref()?;
            host_port(values, &section.base_url, true);
            secrets.push(("token".into(), section.secret_handle.clone()));
            section.enabled
        }
        "adaptive_lighting" => {
            let section = config.adaptive_lighting.as_ref()?;
            for zone in &section.zones {
                for room in &zone.rooms {
                    items.push(serde_json::json!({"name": room, ITEM_ID_KEY: zone.name}));
                }
            }
            put(values, "rooms", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "helpers" => {
            let section = config.helpers.as_ref()?;
            let under = format!("{}/", section.owned_prefix.trim_end_matches('/'));
            for switch in &section.input_booleans {
                let id = switch.path.strip_prefix(&under).unwrap_or(&switch.path);
                // The name as typed, and the id it is kept by: a switch renamed in place keeps
                // its id, so its name need not make it.
                let name = Some(switch.name.trim()).filter(|name| !name.is_empty()).unwrap_or(id);
                items.push(serde_json::json!({"name": name, ITEM_ID_KEY: id}));
            }
            put(values, "switches", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "calendar" => {
            let section = config.calendar.as_ref()?;
            host_port(values, &section.api_base_url, true);
            put(values, "feed_path", Value::from(section.feed_path.clone()));
            secrets.push(("token".into(), section.secret_handle.clone()));
            section.enabled
        }
        "ups" => {
            let section = config.ups.as_ref()?;
            for target in &section.targets {
                let (host, port) = split_target(target);
                items.push(serde_json::json!({"host": host, "port": port.unwrap_or(3493)}));
            }
            put(values, "servers", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "sonos" => {
            let section = config.sonos.as_ref()?;
            for speaker in &section.speakers {
                items.push(serde_json::json!({"host": speaker.host, "speaker_id": speaker.id}));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "appletv" => {
            let section = config.appletv.as_ref()?;
            for device in &section.devices {
                items.push(serde_json::json!({"name": device.id, "host": device.host}));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "cast" => {
            let section = config.cast.as_ref()?;
            for receiver in &section.receivers {
                items.push(serde_json::json!({"name": receiver.id, "host": receiver.host}));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "tv" => {
            let section = config.tv.as_ref()?;
            for television in &section.televisions {
                items.push(serde_json::json!({
                    "name": television.id, "host": television.host, "brand": television.dialect,
                }));
                let slot = if television.dialect.trim() == TV_PAIRED_BRAND { TV_PAIRING_SLOT } else { "key" };
                secrets.push((format!("devices.{}.{slot}", television.id), television.secret_handle.clone()));
                secrets.push((format!("devices.{}.tls", television.id), television.tls_secret_handle.clone()));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "camera" => {
            let section = config.camera.as_ref()?;
            for camera in &section.cameras {
                // A camera added from the app is named `camera-<name>`; one without a name (as
                // a single camera always was) is known by its source id.
                let name = match camera.name.as_deref() {
                    Some(adapter) => device_slug(id, adapter).to_string(),
                    None => camera.source_id.clone(),
                };
                let mut item = serde_json::json!({"name": name});
                if let Some(host) = url_host_of(&camera.device_service_url) {
                    item["host"] = Value::from(host);
                }
                if let Ok(url) = url::Url::parse(&camera.device_service_url) {
                    item["port"] = Value::from(url.port().map_or(CAMERA_DEFAULT_PORT, u64::from));
                }
                if let Some(user) = &camera.username {
                    item["username"] = Value::from(user.clone());
                }
                items.push(item);
                secrets.push((format!("devices.{name}.password"), camera.password.clone()));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "shelly" => {
            let section = config.shelly.as_ref()?;
            for device in &section.devices {
                let name = device_slug(id, &device.name).to_string();
                let mut item = serde_json::json!({"name": name, "family": device.family});
                if let Some(host) = url_host_of(&device.device_base_url) {
                    item["host"] = Value::from(host);
                }
                items.push(item);
                secrets.push((format!("devices.{name}.password"), device.secret_handle.clone()));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "tplink" => {
            let section = config.tplink.as_ref()?;
            for device in &section.devices {
                let name = device_slug(id, &device.name).to_string();
                let mut item = serde_json::json!({"name": name, "host": device.host, "transport": device.transport});
                if let Some(kind) = &device.kind {
                    item["kind"] = Value::String(kind.clone());
                }
                items.push(item);
                secrets.push((format!("devices.{name}.password"), device.secret_handle.clone()));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "wled" => {
            let section = config.wled.as_ref()?;
            for device in &section.devices {
                let name = device_slug(id, &device.name).to_string();
                let mut item = serde_json::json!({"name": name});
                if let Some(host) = url_host_of(&device.device_base_url) {
                    item["host"] = Value::from(host);
                }
                items.push(item);
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "vacuum" => {
            let section = config.vacuum.as_ref()?;
            for robot in &section.robots {
                let name = device_slug(id, &robot.name).to_string();
                let mut item = serde_json::json!({"name": name});
                if let Some(host) = url_host_of(&robot.device_base_url) {
                    item["host"] = Value::from(host);
                }
                items.push(item);
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "meross" => {
            let section = config.meross.as_ref()?;
            for device in &section.devices {
                let name = device_slug(id, &device.name).to_string();
                items.push(serde_json::json!({"name": name, "host": device.host, "family": device.family}));
                secrets.push((format!("devices.{name}.key"), device.secret_handle.clone()));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "sonoff" => {
            let section = config.sonoff.as_ref()?;
            for device in &section.devices {
                let name = device_slug(id, &device.name).to_string();
                items.push(serde_json::json!({
                    "name": name, "host": device.host, "device_id": device.device_id, "dimmer": device.dimmer,
                }));
                secrets.push((format!("devices.{name}.key"), device.secret_handle.clone()));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "tuya" => {
            let section = config.tuya.as_ref()?;
            for device in &section.devices {
                let name = device_slug(id, &device.name).to_string();
                items.push(serde_json::json!({
                    "name": name, "host": device.host,
                    "device_id": device.device_id.clone().unwrap_or_default(),
                    "version": device.version,
                }));
                secrets.push((format!("devices.{name}.local_key"), device.secret_handle.clone()));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "bambu" => {
            let section = config.bambu.as_ref()?;
            for printer in &section.printers {
                let name = device_slug(id, &printer.name).to_string();
                items.push(serde_json::json!({"name": name, "host": printer.host, "serial": printer.serial}));
                secrets.push((format!("devices.{name}.access_code"), printer.access_code_handle.clone()));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "frigate" => {
            let section = config.frigate.as_ref()?;
            for source in &section.sources {
                let name = device_slug(id, &source.name).to_string();
                items.push(serde_json::json!({"name": name, "host": source.host, "backend": source.backend}));
                let field = frigate_secret_field(&source.backend);
                secrets.push((format!("devices.{name}.{field}"), source.secret_handle.clone()));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "solar" => {
            let section = config.solar.as_ref()?;
            for device in &section.devices {
                let name = device_slug(id, &device.name).to_string();
                let mut item = serde_json::json!({"name": name, "dialect": device.dialect});
                if device.dialect == "dsmr" {
                    item["transport"] = Value::from(device.transport.clone());
                }
                if device.transport == "mqtt" {
                    item["topic"] = Value::from(device.topic.clone());
                } else {
                    item["host"] = Value::from(device.host.clone());
                    if device.port != 0 {
                        item["port"] = Value::from(device.port);
                    }
                }
                items.push(item);
                secrets.push((format!("devices.{name}.token"), device.secret_handle.clone()));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "ev" => {
            let section = config.ev.as_ref()?;
            for charger in &section.chargers {
                let name = device_slug(id, &charger.name).to_string();
                items.push(serde_json::json!({"name": name, "host": charger.host}));
                secrets.push((format!("devices.{name}.password"), charger.secret_handle.clone()));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "irrigation" => {
            let section = config.irrigation.as_ref()?;
            for controller in &section.controllers {
                let name = device_slug(id, &controller.name).to_string();
                items.push(serde_json::json!({"name": name, "host": controller.host}));
                secrets.push((format!("devices.{name}.password"), controller.secret_handle.clone()));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        "hvac" => {
            let section = config.hvac.as_ref()?;
            for controller in &section.controllers {
                let name = device_slug(id, &controller.name).to_string();
                items.push(serde_json::json!({"name": name, "host": controller.host, "kind": controller.kind}));
            }
            put(values, "devices", Value::Array(std::mem::take(&mut items)));
            section.enabled
        }
        _ => return None,
    };
    saved.enabled = enabled;
    for (key, value) in secrets {
        let value = value.filter(|value| !value.trim().is_empty());
        // What the hub keeps for itself is no setting a person saved: it is never listed.
        let kept_by_the_hub = matches!(
            key.as_str(),
            "application_key" | "pinned_ca" | "ca_cert" | "client_cert" | "client_key"
        ) || key.rsplit('.').next() == Some(TV_PAIRING_SLOT);
        if !kept_by_the_hub {
            saved.secrets.insert(key.clone(), value.is_some());
        }
        if let Some(handle) = value.filter(|value| crate::config::is_vault_handle(value)) {
            saved.handles.insert(key, handle);
        }
    }
    Some(saved)
}

/// Gives each item of every list in `saved` its id ([`ITEM_ID_KEY`]: the one its section
/// keeps it by) and, where `names` has it, the name it was given as typed.
pub fn with_typed_names(saved: &mut SavedValues, names: &BTreeMap<String, String>) {
    for (group, value) in saved.values.iter_mut() {
        let Some(items) = value.as_array_mut() else {
            continue;
        };
        for item in items.iter_mut().filter_map(Value::as_object_mut) {
            let Some(id) = item.get("name").and_then(Value::as_str).map(str::to_string) else {
                continue;
            };
            if !item.contains_key(ITEM_ID_KEY) {
                item.insert(ITEM_ID_KEY.to_string(), Value::from(id.clone()));
            }
            let id = item.get(ITEM_ID_KEY).and_then(Value::as_str).unwrap_or(&id).to_string();
            if let Some(typed) = names.get(&format!("{group}.{id}")) {
                item.insert("name".to_string(), Value::from(typed.clone()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn local() -> Vec<String> {
        wrath_adapter_setup::default_local_cidrs()
    }

    const PORTS: &[&str] = &["/dev/ttyUSB0"];

    fn ports() -> Vec<String> {
        PORTS.iter().map(|port| (*port).to_string()).collect()
    }

    fn values(raw: Value) -> FieldValues {
        raw.as_object().cloned().unwrap_or_default()
    }

    fn check_with(id: &str, raw: Value, current: &BTreeMap<String, Value>, saved: &BTreeSet<String>) -> Result<Validated, FieldError> {
        let cidrs = local();
        let ports = ports();
        validate_values(
            &spec(id).expect("listed"),
            &values(raw),
            current,
            saved,
            &FormContext { local_cidrs: &cidrs, serial_ports: &ports },
        )
    }

    fn check(id: &str, raw: Value) -> Result<Validated, FieldError> {
        check_with(id, raw, &BTreeMap::new(), &BTreeSet::new())
    }

    /// A Hisense TV is paired after it is added, so its section already names where the hub
    /// keeps what the TV issues then; a TV with certificates is reached encrypted.
    #[test]
    fn a_hisense_tv_names_where_its_pairing_is_kept() {
        let checked = check(
            "tv",
            json!({"devices": [{"name": "Den", "host": "192.168.1.95", "brand": "vidaa"}]}),
        )
        .expect("a Hisense TV needs no key to be added");
        let table =
            build_section("tv", &checked, &BTreeMap::new(), true, &ctx(false)).expect("section");
        let text = toml::to_string(&table).expect("toml");
        let expected = secret_target("tv", "devices.den.pairing").expect("a vault place").handle;
        assert_eq!(expected, "secret://tv-den-pairing");
        assert!(text.contains("dialect = \"vidaa\""), "{text}");
        assert!(text.contains(&format!("secret_handle = \"{expected}\"")), "{text}");
        assert!(!text.contains("secure"), "{text}");

        let handles: BTreeMap<String, String> =
            [("devices.den.tls".to_string(), "secret://tv-den-tls".to_string())].into();
        let table = build_section("tv", &checked, &handles, true, &ctx(false)).expect("section");
        let text = toml::to_string(&table).expect("toml");
        assert!(text.contains("tls_secret_handle = \"secret://tv-den-tls\""), "{text}");
        assert!(text.contains("secure = true"), "{text}");

        // Another brand is given no pairing place it would never write to.
        let lg = check(
            "tv",
            json!({"devices": [{"name": "Den", "host": "192.168.1.95", "brand": "webos"}]}),
        )
        .expect("valid");
        let table = build_section("tv", &lg, &BTreeMap::new(), true, &ctx(false)).expect("section");
        assert!(!toml::to_string(&table).expect("toml").contains("secret_handle"));
    }

    /// A Hisense TV's pairing is the hub's own to keep. It is not listed with the settings,
    /// and renaming the TV or changing its address neither drops it nor moves it; only taking
    /// the TV off the list or giving it another brand lets it go.
    #[test]
    fn a_hisense_tv_keeps_its_pairing_through_every_change_to_its_settings() {
        let slot = "devices.den.pairing";
        let checked = check(
            "tv",
            json!({"devices": [{"name": "Den", "host": "192.168.1.95", "brand": "vidaa"}]}),
        )
        .expect("valid");
        let (saved, section) = saved_again("tv", &checked);
        let handle = saved.handles.get(slot).cloned().expect("the settings know where the pairing is");
        assert_eq!(handle, "secret://tv-den-pairing");
        assert!(!saved.handles.contains_key("devices.den.key"), "a pairing is not a typed key: {:?}", saved.handles);
        assert!(saved.secrets.keys().all(|key| key != slot), "the pairing is listed as a setting: {:?}", saved.secrets);

        // Once paired, every saved secret the settings report is passed back with a change.
        let secrets: BTreeSet<String> = saved.secrets.iter().filter(|(_, saved)| **saved).map(|(key, _)| key.clone()).collect();
        let listed = saved.values["devices"].as_array().unwrap().clone();
        let change = |edit: &dyn Fn(&mut Value)| {
            let mut sent = listed.clone();
            edit(&mut sent[0]);
            check_with("tv", json!({"devices": sent}), &saved.values, &secrets).expect("valid")
        };
        let unchanged = check_with("tv", json!({}), &saved.values, &secrets).expect("valid");
        let renamed = change(&|tv| tv["name"] = json!("Family Room"));
        let moved = change(&|tv| tv["host"] = json!("192.168.1.96"));
        for (what, after) in [("no change", &unchanged), ("a rename", &renamed), ("a new address", &moved)] {
            assert!(after.dropped_secrets.is_empty(), "{what} dropped {:?}", after.dropped_secrets);
            assert!(secret_in_use(slot, after), "{what} let go of the pairing");
            let kept: BTreeMap<String, String> =
                saved.handles.iter().filter(|(key, _)| secret_in_use(key, after)).map(|(k, v)| (k.clone(), v.clone())).collect();
            let (again, after_section) = saved_again_with("tv", after, &kept);
            assert_eq!(again.handles.get(slot), Some(&handle), "{what} moved the pairing");
            assert_eq!(
                after_section["televisions"][0]["secret_handle"],
                section["televisions"][0]["secret_handle"],
                "{what} changed where the TV looks for its pairing"
            );
        }
        assert_eq!(renamed.names["devices.den"], "Family Room");

        // Another brand's TV has no use for it, and a TV taken off the list takes it along.
        let sony = check_with(
            "tv",
            json!({"devices": [{"id": "den", "name": "Den", "host": "192.168.1.95", "brand": "bravia", "key": "0000"}]}),
            &saved.values,
            &secrets,
        )
        .expect("valid");
        assert!(!secret_in_use(slot, &sony));
        let other = check_with(
            "tv",
            json!({"devices": [{"name": "Loft", "host": "192.168.1.97", "brand": "vidaa"}]}),
            &saved.values,
            &secrets,
        )
        .expect("valid");
        assert!(!secret_in_use(slot, &other));
    }

    #[test]
    fn household_forms_save_handles_and_restore_settings_without_credentials() {
        for id in ["energy", "alarm", "presence", "notify"] {
            let checked = check(id, sample(id)).unwrap_or_else(|err| panic!("{id}: {err:?}"));
            let (saved, table) = saved_again(id, &checked);
            let file = render_managed_file(id, table.clone(), &checked.names);
            let parsed = crate::managed::parse_managed(id, &file, |_| None).unwrap();
            assert!(crate::managed::section_enabled(&parsed, id));
            if id == "energy" {
                assert_eq!(table["currency"].as_str(), Some("USD"));
                assert!(checked.secrets.is_empty());
            } else {
                assert!(!checked.secrets.is_empty());
            }
            for (key, value) in &checked.secrets {
                let target = secret_target(id, key).unwrap();
                assert_eq!(target.owner, format!("/adapters/{id}"));
                assert_eq!(saved.handles[key], target.handle);
                assert!(file.contains(&target.handle));
                assert!(!file.contains(value.as_str()));
                assert!(!json!(saved.values).to_string().contains(value.as_str()));
            }
            let again = check_with(id, json!({}), &saved.values, &saved.handles.keys().cloned().collect()).unwrap();
            assert_eq!(checked.values, again.values);
            assert_eq!(checked.names, again.names);
            assert_eq!(table, saved_again_with(id, &again, &saved.handles).1);
        }
    }

    #[test]
    fn an_alarm_can_watch_sensors_without_pin_slots_until_a_pin_is_required() {
        let mut form = json!({"sensors": sample("alarm")["sensors"]});
        let checked = check("alarm", form.clone()).expect("a sensor-only panel");
        let (saved, _) = saved_again("alarm", &checked);
        assert!(saved.handles.is_empty());
        assert_eq!(saved.values["users"], json!([]));
        form["require_pin_to_disarm"] = json!(true);
        assert!(check("alarm", form).is_err());
        assert!(check("alarm", json!({})).is_err());
    }

    #[test]
    fn household_forms_refuse_invalid_input_before_saving() {
        for (id, key, bad) in [
            ("energy", "import_rate_per_kwh", json!(-1)),
            ("energy", "bindings", json!([{"glob":"meter","role":"solar"}])),
            ("alarm", "entry_secs", json!(1.5)),
            ("alarm", "users", json!([{"name":"Guest","pin":"12"}])),
            ("presence", "people", json!([{"name":"Guest","wifi_macs":"bad"}])),
            ("notify", "allowed_cidrs", json!("0.0.0.0/0")),
            ("notify", "allowed_cidrs", json!("192.168.2.0/24")),
            ("notify", "channels", json!([{"name":"Door","kind":"webhook","url":"http://192.168.1.20"}])),
        ] {
            let mut raw = sample(id);
            raw[key] = bad;
            assert!(check(id, raw).is_err(), "{id}.{key}");
        }
        for url in ["https://example.org", "http://192.168.1.10/?token=x", "http://u:p@192.168.1.10"] {
            let mut raw = sample("notify");
            raw["channels"][0]["url"] = json!(url);
            assert!(check("notify", raw).is_err());
        }
    }

    /// A filled-in form for every integration the app adds.
    fn sample(id: &str) -> Value {
        match id {
            "energy" => json!({"import_rate_per_kwh":0.21, "export_rate_per_kwh":0.07,
                "price_source":"/prices/day", "bindings":[{"glob":"/meter/**","role":"grid_import"}]}),
            "alarm" => json!({"users":[{"name":"Guest","pin":"402917","can_panic":false}],
                "sensors":[{"name":"Door","path":"/home/door","kind":"contact","zone":"perimeter","invert":true}],
                "require_pin_to_disarm":true,"entry_secs":12,"exit_secs":45,"max_failures":4,"lockout_secs":120}),
            "presence" => json!({"people":[{"name":"Guest","wifi_macs":"00:11:22:33:44:55",
                "webhook_secret":"example-location-signing-key-12345"}],
                "zones":[{"name":"Home","latitude":51.5,"longitude":0,"radius_m":150}]}),
            "notify" => json!({"channels":[{"name":"Alerts","kind":"ntfy","url":"http://192.168.1.10",
                "topic":"house","secret":"example-topic-token"},{"name":"Events","kind":"webhook",
                "url":"http://192.168.1.11/notify","secret":"example-webhook-signing-key-12345"}],
                "allowed_cidrs":"192.168.1.0/24"}),
            "weather" | "sun" => json!({"latitude": 52.37, "longitude": 4.9}),
            "zwave" => json!({"host": "192.168.1.30"}),
            "zigbee" => json!({"host": "192.168.1.31", "username": "wrath", "password": "pw"}),
            "lifx" => json!({"lights": [{"name": "Desk lamp", "host": "192.168.1.40"}]}),
            "govee" => json!({}),
            "wiz" => json!({"lights": [{"name": "Porch", "host": "192.168.1.60"}]}),
            "ble" => json!({}),
            "insteon" => json!({"serial_port": "/dev/ttyUSB0"}),
            "ha_bridge" => json!({"host": "192.168.1.40", "token": "t"}),
            "esphome" => json!({"host": "192.168.1.50"}),
            "mqtt" => json!({"host": "192.168.1.20"}),
            "matter" => json!({"host": "192.168.1.32"}),
            "hue" | "lutron" => json!({"host": "192.168.1.10"}),
            "homekit_controller" => json!({"host": "192.168.1.60", "port": 5001, "setup_code": "482-91-375"}),
            "homekit" => json!({}),
            "shelly" => json!({"devices": [
                {"name": "Kitchen relay", "host": "192.168.1.21", "family": "switch"},
                {"name": "Porch", "host": "192.168.1.22", "family": "cover", "password": "pw"}]}),
            "tplink" => json!({"devices": [
                {"name": "Desk", "host": "192.168.1.23", "kind": "plug", "transport": "kasa"},
                {"name": "Lamp", "host": "192.168.1.24", "kind": "bulb", "transport": "klap", "email": "a@example.com", "password": "pw"}]}),
            "wled" => json!({"devices": [{"name": "Shelf", "host": "192.168.1.91"}, {"name": "Desk", "host": "192.168.1.92"}]}),
            "sonos" => json!({"devices": [{"host": "192.168.1.90", "speaker_id": "RINCON_000E58000001"}]}),
            "meross" => json!({"devices": [{"name": "Garage", "host": "192.168.1.102", "family": "garage", "key": "k"}]}),
            "sonoff" => json!({"devices": [{"name": "Basement", "host": "192.168.1.101", "device_id": "1000abcdef", "key": "k"}]}),
            "tuya" => json!({"devices": [{"name": "Fan", "host": "192.168.1.95", "device_id": "bf0123456789abcdef", "local_key": "0123456789abcdef", "version": "3.3"}]}),
            "bambu" => json!({"devices": [{"name": "X1", "host": "192.168.1.96", "serial": "01S00A000000001", "access_code": "12345678"}]}),
            "camera" => json!({"devices": [
                {"name": "Porch", "host": "192.168.1.80", "username": "viewer", "password": "pw"},
                {"name": "Garden", "host": "192.168.1.81", "port": 2020}]}),
            "ups" => json!({"servers": [{"host": "192.168.1.5"}]}),
            "appletv" => json!({"devices": [{"name": "Living room", "host": "192.168.1.92"}]}),
            "cast" => json!({"devices": [{"name": "Kitchen speaker", "host": "192.168.1.93"}]}),
            "tv" => json!({"devices": [{"name": "Living room", "host": "192.168.1.94", "brand": "bravia", "key": "0000"}]}),
            "frigate" => json!({"devices": [
                {"name": "NVR", "host": "192.168.1.97", "backend": "frigate"},
                {"name": "Door", "host": "192.168.1.98", "backend": "reolink", "username": "admin", "password": "pw"}]}),
            "solar" => json!({"devices": [{"name": "Roof", "host": "192.168.1.70", "dialect": "envoy", "token": "t"}]}),
            "ev" => json!({"devices": [{"name": "Driveway", "host": "192.168.1.75"}]}),
            "irrigation" => json!({"devices": [{"name": "Garden", "host": "192.168.1.76", "password": "opendoor"}]}),
            "vacuum" => json!({"devices": [{"name": "Robot", "host": "192.168.1.77"}]}),
            "hvac" => json!({"devices": [{"name": "Hall", "host": "192.168.1.78", "kind": "venstar"}]}),
            "unifi" => json!({"host": "192.168.1.1", "api_key": "k"}),
            "media" => json!({"host": "192.168.1.79", "token": "t"}),
            "calendar" => json!({"host": "192.168.1.81", "feed_path": "/calendars/home.ics"}),
            "adaptive_lighting" => json!({"rooms": [{"name": "Gästrum"}, {"name": "Kitchen"}]}),
            "helpers" => json!({"switches": [{"name": "Guest mode"}, {"name": "Porch light"}]}),
            other => panic!("no sample for {other}"),
        }
    }

    /// The handles a form's secrets get: where the hub seals them, or (paired and guided
    /// integrations) what their setup seals.
    fn handles_for(id: &str, checked: &Validated) -> BTreeMap<String, String> {
        let mut handles: BTreeMap<String, String> = match id {
            "ha_bridge" => [("token", "secret://adapters/ha-bridge/ha.x.access_token")].into(),
            "hue" => [
                ("application_key", "secret://adapters/hue/hue.x.application_key"),
                ("pinned_ca", "secret://adapters/hue/hue.x.bridge_cert_pem"),
            ]
            .into(),
            "lutron" => [
                ("ca_cert", "secret://adapters/lutron/lutron.lutron.leap_ca_pem"),
                ("client_cert", "secret://adapters/lutron/lutron.lutron.leap_client_cert_pem"),
                ("client_key", "secret://adapters/lutron/lutron.lutron.leap_client_key_pem"),
            ]
            .into(),
            "homekit_controller" => [("setup_code", "secret://adapters/homekit-controller/homekit.x.setup_code")].into(),
            "mqtt" | "esphome" => BTreeMap::new(),
            _ => BTreeMap::new(),
        }
        .into_iter()
        .map(|(k, v): (&str, &str)| (k.to_string(), v.to_string()))
        .collect();
        if matches!(spec(id).unwrap().engine, Engine::Generic) {
            for key in checked.secrets.keys() {
                handles.insert(key.clone(), secret_target(id, key).expect("a vault place").handle);
            }
        }
        handles
    }

    fn base(dir: &str, watch_only: bool) -> String {
        let profile = if watch_only { "safety_profile = \"side_by_side_readonly\"\n[flows]\nenabled = false\n" } else { "" };
        format!("[daemon]\ndata_dir = \"{dir}\"\nstate_db = \"{dir}/state.db\"\n{profile}[vault]\nenabled = true\npath = \"{dir}/vault.bin\"\n")
    }

    fn ctx(watch_only: bool) -> SectionContext<'static> {
        SectionContext {
            data_dir: std::path::Path::new("/var/lib/wrath"),
            local_cidrs: Box::leak(local().into_boxed_slice()),
            current_homekit_ip: None,
            watch_only,
        }
    }

    #[test]
    fn every_integration_the_hub_can_start_has_an_add_path_or_a_worded_reason() {
        let mut forms = 0;
        for id in crate::integrations::INTEGRATION_IDS {
            match (spec(id), hub_part_reason(id)) {
                (Some(spec), None) => match spec.add_method() {
                    AddMethod::Form | AddMethod::Pairing => {
                        forms += 1;
                        assert!(spec.reason.is_empty(), "{id} is added from the app");
                    }
                    AddMethod::ConfigFile => {
                        let reason = spec.config_file_reason();
                        assert_ne!(reason, CONFIG_FILE_MESSAGE, "{id} needs a reason of its own");
                        assert!(reason.ends_with('.') && reason.contains(crate::integrations::display_name(id).split(' ').next().unwrap_or_default()) || reason.contains("integration") || reason.len() > 40, "{id}: {reason}");
                    }
                },
                (None, Some(reason)) => assert!(reason.ends_with('.'), "{id}: {reason}"),
                (Some(_), Some(_)) => panic!("{id} is both a hub part and in the catalog"),
                (None, None) => panic!("{id} has neither an add path nor a reason"),
            }
        }
        assert!(forms >= 38, "only {forms} integrations can be added from the app");
        // Cloud sign-ins stay in wrath.toml, with the wording the app shows.
        assert_eq!(spec("nest").unwrap().config_file_reason(), NEEDS_CLOUD_SIGN_IN_MESSAGE);
        assert!(spec("nest").unwrap().needs_cloud_sign_in());
        assert!(spec("aladdin").unwrap().needs_cloud_sign_in());
        assert!(!spec("alarm").unwrap().needs_cloud_sign_in());
        assert_eq!(spec("lutron").unwrap().add_method(), AddMethod::Pairing);
        assert_eq!(spec("hue").unwrap().add_method(), AddMethod::Pairing);
    }

    /// Apple Home listens where its form says: every network connection on 51826 by default,
    /// or the port and the address chosen, and both read back for the settings screen.
    #[test]
    fn apple_home_listens_on_the_port_and_address_in_its_form() {
        let section_for = |values: Value| {
            let checked = check("homekit", values).expect("valid");
            let section = build_section("homekit", &checked, &BTreeMap::new(), true, &ctx(false)).expect("section");
            section.get("bind_addr").and_then(toml::Value::as_str).map(str::to_owned)
        };
        assert_eq!(APPLE_HOME_BIND_ADDR, "[::]:51826");
        assert_eq!(section_for(json!({})).as_deref(), Some(APPLE_HOME_BIND_ADDR));
        assert_eq!(section_for(json!({ "port": 51900 })).as_deref(), Some("[::]:51900"));
        for bind in ["0.0.0.0:51826", "[::]:51826"] {
            let raw = format!("{}[homekit]\nenabled = true\nbind_addr = \"{bind}\"\n", base("/tmp/hk", false));
            let config = DaemonConfig::from_toml_str(&raw).unwrap();
            let addr = config.homekit.as_ref().unwrap().bind_addr;
            assert_eq!(addr.to_string(), bind);
            let saved = values_from_config("homekit", &config).unwrap();
            assert_eq!(saved.values.get("port"), Some(&json!(51826)));
            assert!(!saved.values.contains_key("listen_address"));
            let checked = check("homekit", json!(saved.values)).unwrap();
            let editing = SectionContext { current_homekit_ip: Some(addr.ip()), ..ctx(false) };
            let section = build_section("homekit", &checked, &BTreeMap::new(), true, &editing).unwrap();
            assert_eq!(section["bind_addr"].as_str(), Some(bind));
        }
        assert_eq!(
            section_for(json!({ "port": 51900, "listen_address": "192.168.1.20" })).as_deref(),
            Some("192.168.1.20:51900")
        );
        assert!(check("homekit", json!({ "port": 0 })).is_err());
        assert!(check("homekit", json!({ "listen_address": "0.0.0.0" })).is_err(), "empty means every connection");
        assert!(check("homekit", json!({ "listen_address": "8.8.8.8" })).is_err());

        let file = render_managed_file(
            "homekit",
            build_section(
                "homekit",
                &check("homekit", json!({ "port": 51900, "listen_address": "192.168.1.20" })).unwrap(),
                &BTreeMap::new(),
                true,
                &ctx(false),
            )
            .unwrap(),
            &BTreeMap::new(),
        );
        let config = crate::config::DaemonConfig::from_toml_str(&format!("{}{file}", base("/tmp/hk", false))).unwrap();
        let saved = values_from_config("homekit", &config).expect("read back");
        assert_eq!(saved.values.get("port"), Some(&json!(51900)));
        assert_eq!(saved.values.get("listen_address"), Some(&json!("192.168.1.20")));
    }

    #[test]
    fn homekit_direct_control_requires_an_explicit_opt_in() {
        for (values, expected) in [
            (json!({}), false),
            (json!({"allow_critical_control": true}), true),
            (json!({"allow_critical_control": false}), false),
        ] {
            let checked = check("homekit", values).unwrap();
            let (saved, _) = saved_again("homekit", &checked);
            assert_eq!(saved.values["allow_critical_control"], expected);
        }
    }

    #[test]
    fn homekit_exclusions_and_groups_round_trip_through_settings() {
        let paths = json!([{"path": "/home/hue/**"}, {"path": "/home/insteon/hall-switch"}]);
        let checked = check("homekit", json!({"exclude": paths, "include_groups": true})).unwrap();
        let (saved, _) = saved_again("homekit", &checked);
        assert_eq!(saved.values["exclude"], paths);
        assert_eq!(saved.values["include_groups"], true);

        let cleared = check_with(
            "homekit", json!({"exclude": [], "include_groups": false}), &saved.values, &BTreeSet::new(),
        ).unwrap();
        let (saved, _) = saved_again("homekit", &cleared);
        assert_eq!(saved.values["exclude"], json!([]));
        assert_eq!(saved.values["include_groups"], false);
    }

    #[test]
    fn homekit_exclusion_errors_point_to_the_invalid_path() {
        for path in [" ", "home/hue", "/home/**/lamp"] {
            let bad = json!({"exclude": [{"path": "/home/plug"}, {"path": path}]});
            let err = check("homekit", bad).expect_err("invalid path");
            assert_eq!(err.field, "exclude.1.path");
        }
    }

    #[test]
    fn every_form_builds_a_section_the_hub_accepts_and_reads_back() {
        let dir = "/tmp/catalog-test";
        for id in addable_ids() {
            let checked = check(id, sample(id)).unwrap_or_else(|err| panic!("{id}: {err:?}"));
            let handles = handles_for(id, &checked);
            let mut section = build_section(id, &checked, &handles, true, &ctx(false))
                .unwrap_or_else(|| panic!("{id}: no section"));
            if id == "bambu" {
                // The add flow saves the certificate each printer shows (`cert_pin`); a printer
                // added from the app never skips certificate checking.
                let Some(toml::Value::Array(printers)) = section.get_mut("printers") else {
                    panic!("bambu: no printers");
                };
                for printer in printers.iter_mut() {
                    let table = printer.as_table_mut().expect("printer table");
                    assert!(!table.contains_key("tls_insecure"), "bambu skips certificate checks");
                    table.insert("pinned_cert_sha256".into(), toml::Value::String("ab".repeat(32)));
                }
            }
            let file = render_managed_file(id, section, &BTreeMap::new());
            assert!(!file.contains("pw\"") && !file.contains("\"k\"") && !file.contains("opendoor"), "{id} holds a secret: {file}");
            let config = crate::config::DaemonConfig::from_toml_str(&format!("{}{file}", base(dir, false)))
                .unwrap_or_else(|err| panic!("{id}: {err}\n{file}"));
            let saved = values_from_config(id, &config).unwrap_or_else(|| panic!("{id}: no read-back"));
            assert!(saved.enabled, "{id}");
            // The settings screen's values pass the form again, keeping saved secrets.
            let saved_secrets: BTreeSet<String> =
                saved.secrets.iter().filter(|(_, present)| **present).map(|(key, _)| key.clone()).collect();
            let again = check_with(id, json!({}), &saved.values, &saved_secrets)
                .unwrap_or_else(|err| panic!("{id} read back: {err:?} from {:?}", saved.values));
            assert_eq!(again.values, checked.values, "{id}");
            for key in checked.secrets.keys() {
                assert!(saved.secrets.get(key).copied().unwrap_or(false), "{id}: {key} is not reported saved");
                assert_eq!(saved.handles.get(key), handles.get(key), "{id}: {key}");
            }
        }
    }

    /// A name a person types is the device's name exactly, in any language; its id is a plain
    /// word that stays unique. A name too long is refused with the rule, never cut, and one
    /// that cannot be seen is refused.
    #[test]
    fn a_typed_device_name_is_kept_exactly_and_its_id_stays_unique() {
        let typed = ["Bob's lamp", "Café", "غرفة النوم", "客厅", "💡 Desk"];
        let switches: Vec<Value> = typed.iter().map(|name| json!({"name": name})).collect();
        let checked = check("helpers", json!({"switches": switches})).unwrap();
        let section = build_section("helpers", &checked, &BTreeMap::new(), true, &ctx(false)).unwrap();
        let file = render_managed_file("helpers", section, &BTreeMap::new());
        let config = crate::config::DaemonConfig::from_toml_str(&format!("{}{file}", base("/tmp/catalog-test", false)))
            .unwrap_or_else(|err| panic!("{err}\n{file}"));
        let helpers = config.helpers.as_ref().expect("a helpers section");
        let names: Vec<&str> = helpers.input_booleans.iter().map(|switch| switch.name.as_str()).collect();
        assert_eq!(names, typed);
        let paths: BTreeSet<&str> = helpers.input_booleans.iter().map(|switch| switch.path.as_str()).collect();
        assert_eq!(paths.len(), typed.len(), "{paths:?}");
        assert!(paths.contains("/helpers/bob-s-lamp") && paths.contains("/helpers/cafe"), "{paths:?}");
        // The settings show the names as typed, and pass the form again unchanged.
        let saved = values_from_config("helpers", &config).unwrap();
        let shown: Vec<&str> = saved.values["switches"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect();
        assert_eq!(shown, typed);
        let again = check_with("helpers", json!({}), &saved.values, &BTreeSet::new()).unwrap();
        assert_eq!(again.values, checked.values);

        let long = check("helpers", json!({"switches": [{"name": "x".repeat(41)}]})).unwrap_err();
        assert_eq!((long.field.as_str(), long.message.as_str()), ("switches.0.name", "Use a device name of 40 characters or fewer."));
        let unseen = check("wled", json!({"devices": [{"name": "\u{200b}", "host": "192.168.1.91"}]})).unwrap_err();
        assert_eq!((unseen.field.as_str(), unseen.message.as_str()), ("devices.0.name", "Give the device a name."));
        let close = check("helpers", json!({"switches": [{"name": "Bob's lamp"}, {"name": "Bob s lamp"}]})).unwrap_err();
        assert_eq!(close.field, "switches.1.name");
        // Any integration takes a name in any language.
        assert!(check("wled", json!({"devices": [{"name": "客厅", "host": "192.168.1.91"}]})).is_ok());
    }

    #[test]
    fn helpers_add_named_switches_that_live_in_the_hub() {
        let entry = spec("helpers").expect("helpers is in the catalog");
        assert_eq!(entry.add_method(), AddMethod::Form);
        assert_eq!(hub_part_reason("helpers"), None);

        let checked = check("helpers", sample("helpers")).unwrap();
        let section = build_section("helpers", &checked, &BTreeMap::new(), true, &ctx(false)).unwrap();
        let file = render_managed_file("helpers", section, &BTreeMap::new());
        let config = crate::config::DaemonConfig::from_toml_str(&format!("{}{file}", base("/tmp/catalog-test", false)))
            .unwrap_or_else(|err| panic!("{err}\n{file}"));
        let helpers = config.helpers.as_ref().expect("a helpers section");
        let switches: Vec<(&str, &str, bool)> = helpers
            .input_booleans
            .iter()
            .map(|switch| (switch.path.as_str(), switch.name.as_str(), switch.initial))
            .collect();
        assert_eq!(
            switches,
            [("/helpers/guest-mode", "Guest mode", false), ("/helpers/porch-light", "Porch light", false)]
        );
        assert!(helpers.input_numbers.is_empty() && helpers.timers.is_empty());

        let missing = check("helpers", json!({"switches": [{"name": "  "}]})).unwrap_err();
        assert_eq!(missing.field, "switches.0.name");
        let twice = check("helpers", json!({"switches": [{"name": "Porch"}, {"name": "porch"}]})).unwrap_err();
        assert_eq!(
            twice.message,
            "Give each device its own name. Number 1 in this list is called Porch here, also when it shows under a name you gave it."
        );
        // Renaming the first switch to the third's name blames the one that was renamed.
        let saved: BTreeMap<String, Value> =
            BTreeMap::from([("switches".to_owned(), json!([{"name": "Alpha"}, {"name": "Beta"}, {"name": "Gamma"}]))]);
        let renamed = check_with(
            "helpers",
            json!({"switches": [{"name": "Gamma"}, {"name": "Beta"}, {"name": "Gamma"}]}),
            &saved,
            &BTreeSet::new(),
        )
        .unwrap_err();
        assert_eq!(renamed.field.as_str(), "switches.0.name");
        assert!(renamed.message.starts_with(DUPLICATE_NAME_MESSAGE), "{}", renamed.message);
        assert!(renamed.message.contains("Number 3 in this list is called Gamma"), "{}", renamed.message);
        assert!(check("helpers", json!({"switches": []})).is_err());
        assert_eq!(helper_switch_name("guest-mode"), "Guest mode");

        // "Café" typed with one accented letter or with an accent after the `e` is one name;
        // "Cafe" without the accent is another, and gets a device of its own.
        let forms = check("helpers", json!({"switches": [{"name": "Caf\u{e9}"}, {"name": "Cafe\u{301}"}]})).unwrap_err();
        assert_eq!(forms.field.as_str(), "switches.1.name");
        assert!(forms.message.starts_with(DUPLICATE_NAME_MESSAGE), "{}", forms.message);
        let accent = check("helpers", json!({"switches": [{"name": "Caf\u{e9}"}, {"name": "Cafe"}]})).unwrap();
        let section = build_section("helpers", &accent, &BTreeMap::new(), true, &ctx(false)).unwrap();
        let file = render_managed_file("helpers", section, &BTreeMap::new());
        let config = crate::config::DaemonConfig::from_toml_str(&format!("{}{file}", base("/tmp/catalog-test", false)))
            .unwrap_or_else(|err| panic!("{err}\n{file}"));
        let paths: Vec<&str> = config.helpers.as_ref().unwrap().input_booleans.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(paths.len(), 2);
        assert_ne!(paths[0], paths[1]);
    }

    #[test]
    fn device_control_flags_match_the_watch_only_rule() {
        let dir = "/tmp/catalog-test";
        for id in addable_ids() {
            let spec = spec(id).unwrap();
            let checked = check(id, sample(id)).unwrap();
            let section = build_section(id, &checked, &handles_for(id, &checked), true, &ctx(true)).unwrap();
            let file = render_managed_file(id, section, &BTreeMap::new());
            let result = crate::config::DaemonConfig::from_toml_str(&format!("{}{file}", base(dir, true)));
            assert_eq!(result.is_err(), spec.controls_devices, "{id}: {result:?}");
        }
    }

    #[test]
    fn devices_are_named_by_the_person_and_kept_apart() {
        let checked = check("shelly", sample("shelly")).unwrap();
        let section = build_section("shelly", &checked, &handles_for("shelly", &checked), true, &ctx(false)).unwrap();
        let devices = section["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0]["name"].as_str(), Some("shelly-kitchen-relay"));
        assert_eq!(devices[0]["owned_prefix"].as_str(), Some("/shelly/kitchen-relay"));
        assert_eq!(devices[0]["device_base_url"].as_str(), Some("http://192.168.1.21"));
        assert_eq!(devices[0]["allowed_cidrs"].as_array().map(Vec::len), Some(1));
        // A password moves the device to a secure connection, as the integration requires.
        assert_eq!(devices[1]["device_base_url"].as_str(), Some("https://192.168.1.22"));
        assert_eq!(devices[1]["secret_handle"].as_str(), Some("secret://shelly-porch-password"));

        let dup = check("wled", json!({"devices": [{"name": "Desk", "host": "192.168.1.91"}, {"name": "desk!", "host": "192.168.1.92"}]}));
        let err = dup.unwrap_err();
        assert_eq!(err.field.as_str(), "devices.1.name");
        assert!(err.message.starts_with(CLOSE_NAME_MESSAGE), "{}", err.message);
        let outside = check("wled", json!({"devices": [{"name": "Desk", "host": "8.8.8.8"}]})).unwrap_err();
        assert_eq!((outside.code, outside.field.as_str()), ("host_not_local", "devices.0.host"));
        let unknown = check("wled", json!({"devices": [{"name": "Desk", "host": "192.168.1.91", "owned_prefix": "/x"}]})).unwrap_err();
        assert_eq!(unknown.field, "devices.0.owned_prefix");
        assert_eq!(check("wled", json!({"devices": []})).unwrap_err().field, "devices");
        let many: Vec<Value> = (0..33).map(|n| json!({"name": format!("d{n}"), "host": "192.168.1.91"})).collect();
        assert_eq!(check("wled", json!({"devices": many})).unwrap_err().field, "devices");
        let cameras: Vec<Value> = (0..33).map(|n| json!({"name": format!("c{n}"), "host": "192.168.1.80"})).collect();
        assert_eq!(check("camera", json!({"devices": cameras})).unwrap_err().field, "devices");
        let missing_key = check("meross", json!({"devices": [{"name": "Garage", "host": "192.168.1.102", "family": "garage"}]})).unwrap_err();
        assert_eq!(missing_key.field, "devices.0.key");
        assert_eq!(slug("  Kitchen  relay #2 "), Some("kitchen-relay-2".to_string()));
        assert!(slug("!!!").is_some_and(|id| id.starts_with("device-")));
        assert_eq!(slug("\u{200b}"), None);
        assert_eq!(slug(&"x".repeat(41)), None);
    }

    /// A home has several cameras. Each added camera runs under its own name, at its own
    /// address and port, may be reached only there, and keeps its password in its own place.
    #[test]
    fn cameras_added_together_each_keep_their_own_name_address_and_password() {
        let spec = spec("camera").unwrap();
        let group = serde_json::to_value(spec.fields[0].form_field()).unwrap();
        assert_eq!(group["max_items"], 32);
        assert_eq!(group["add_label"], ADD_ANOTHER_LABEL);
        assert!(!group["help"].as_str().unwrap().contains("One ONVIF camera."), "{group}");

        let two = json!({"devices": [
            {"name": "Porch", "host": "192.168.1.80", "username": "viewer", "password": "porch-pw"},
            {"name": "Garden", "host": "192.168.1.81", "port": 2020, "username": "viewer", "password": "garden-pw"}]});
        let checked = check("camera", two).unwrap();
        let porch = secret_target("camera", "devices.porch.password").unwrap();
        let garden = secret_target("camera", "devices.garden.password").unwrap();
        assert_ne!(porch.owner, garden.owner, "each camera's password has its own place");
        assert_ne!(porch.handle, garden.handle);

        let handles = handles_for("camera", &checked);
        let section = build_section("camera", &checked, &handles, true, &ctx(false)).unwrap();
        let cameras = section["cameras"].as_array().unwrap();
        let field = |index: usize, key: &str| cameras[index][key].as_str().unwrap_or_default().to_string();
        assert_eq!(cameras.len(), 2);
        assert_eq!((field(0, "name"), field(1, "name")), ("camera-porch".into(), "camera-garden".into()));
        assert_eq!((field(0, "path"), field(1, "path")), ("/cameras/porch".into(), "/cameras/garden".into()));
        assert_eq!(field(0, "device_service_url"), "https://192.168.1.80/onvif/device_service");
        assert_eq!(field(1, "device_service_url"), "https://192.168.1.81:2020/onvif/device_service");
        assert_eq!(field(0, "password"), porch.handle);
        assert_eq!(field(1, "password"), garden.handle);
        assert_ne!(field(0, "secret_handle"), field(1, "secret_handle"));
        let cidrs = |index: usize| -> Vec<String> {
            cameras[index]["allowed_cidrs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|cidr| cidr.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(cidrs(0), ["127.0.0.1/32", "192.168.1.80/32"]);
        assert_eq!(cidrs(1), ["127.0.0.1/32", "192.168.1.81/32"]);

        // The hub accepts it, and the settings screen reads both cameras back.
        let file = render_managed_file("camera", section, &BTreeMap::new());
        let config = crate::config::DaemonConfig::from_toml_str(&format!("{}{file}", base("/tmp/catalog-test", false)))
            .unwrap_or_else(|err| panic!("{err}\n{file}"));
        let saved = values_from_config("camera", &config).unwrap();
        let names: Vec<&str> = saved.values["devices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["porch", "garden"]);
        assert_eq!(saved.handles.get("devices.porch.password"), Some(&porch.handle));
        assert_eq!(saved.handles.get("devices.garden.password"), Some(&garden.handle));
    }

    /// A camera set up before cameras had names keeps running as it did, and the settings
    /// screen knows it by its source id.
    #[test]
    fn a_camera_without_a_name_reads_back_as_before() {
        let file = "[camera]\nenabled = true\n\n[[camera.cameras]]\npath = \"/cameras/porch\"\nsource_id = \"porch\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"https://192.168.1.80/onvif/device_service\"\nusername = \"viewer\"\npassword = \"secret://adapters/wrath-adapter-camera/camera.app.password\"\nsecret_handle = \"secret://camera-credential\"\nallowed_cidrs = [\"127.0.0.1/32\", \"192.168.1.80/32\"]\n";
        let config = crate::config::DaemonConfig::from_toml_str(&format!("{}{file}", base("/tmp/catalog-test", false)))
            .unwrap_or_else(|err| panic!("{err}\n{file}"));
        assert_eq!(config.camera.as_ref().unwrap().cameras[0].adapter_name(), "wrath-adapter-camera");
        let saved = values_from_config("camera", &config).unwrap();
        assert_eq!(
            saved.values["devices"],
            json!([{"name": "porch", "host": "192.168.1.80", "port": 80, "username": "viewer"}])
        );
        assert_eq!(
            saved.handles.get("devices.porch.password").map(String::as_str),
            Some("secret://adapters/wrath-adapter-camera/camera.app.password")
        );
    }

    #[test]
    fn a_change_keeps_the_saved_secrets_of_devices_that_stay() {
        let saved_secrets: BTreeSet<String> = ["devices.garage.key".to_string()].into();
        let current: BTreeMap<String, Value> =
            [("devices".to_string(), json!([{"name": "garage", "host": "192.168.1.102", "family": "garage"}]))].into();
        let renamed = check_with(
            "meross",
            json!({"devices": [{"name": "Garage", "host": "192.168.1.103", "family": "garage"}]}),
            &current,
            &saved_secrets,
        )
        .unwrap();
        assert!(renamed.secrets.is_empty());
        assert!(secret_in_use("devices.garage.key", &renamed));
        let other = check_with(
            "meross",
            json!({"devices": [{"name": "Shed", "host": "192.168.1.104", "family": "plug"}]}),
            &current,
            &saved_secrets,
        );
        assert_eq!(other.unwrap_err().field, "devices.0.key", "a new device needs its own key");
    }

    #[test]
    fn secrets_are_sealed_where_their_adapter_looks_and_in_the_shape_it_reads() {
        let shelly = secret_target("shelly", "devices.porch.password").unwrap();
        assert_eq!(shelly.owner, "/adapters/shelly-porch");
        assert_eq!(shelly.handle, "secret://shelly-porch-password");
        let tv = secret_target("tv", "devices.living-room.key").unwrap();
        assert_eq!((tv.owner.as_str(), tv.handle.as_str()), ("/adapters/tv", "secret://tv-living-room-key"));
        let unifi = secret_target("unifi", "api_key").unwrap();
        assert_eq!((unifi.owner.as_str(), unifi.handle.as_str()), ("/adapters/unifi", "secret://unifi-api_key"));
        let zigbee = secret_target("zigbee", "password").unwrap();
        assert_eq!(zigbee.handle, "secret://adapters/zigbee/zigbee.app.password");
        let camera = secret_target("camera", "devices.porch.password").unwrap();
        assert_eq!(camera.owner, "/adapters/camera-porch");
        assert_eq!(camera.handle, "secret://adapters/camera-porch/camera.app.password");

        let tplink = check("tplink", sample("tplink")).unwrap();
        let joined = secret_value(&spec("tplink").unwrap(), "devices.lamp.password", &tplink).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&joined).unwrap(), json!({"username": "a@example.com", "password": "pw"}));
        let irrigation = check("irrigation", sample("irrigation")).unwrap();
        let digest = secret_value(&spec("irrigation").unwrap(), "devices.garden.password", &irrigation).unwrap();
        assert_eq!(digest.len(), 32);
        assert!(!format!("{tplink:?}").contains("a@example.com"));

        // A user name and its password go together.
        let half = check("tplink", json!({"devices": [{"name": "Lamp", "host": "192.168.1.24", "kind": "bulb", "transport": "klap", "email": "a@example.com"}]}));
        assert_eq!(half.unwrap_err().field, "devices.0.password");
        let other_half = check("frigate", json!({"devices": [{"name": "Door", "host": "192.168.1.98", "backend": "reolink", "password": "pw"}]}));
        assert_eq!(other_half.unwrap_err().field, "devices.0.username");
    }

    #[test]
    fn serial_ports_are_offered_and_only_those_are_accepted() {
        let insteon = spec("insteon").unwrap();
        let field = insteon.fields[0].form_field_with(&ports());
        assert_eq!(field.kind, FieldKind::Select);
        assert_eq!(field.options.as_ref().map(Vec::len), Some(1));
        assert_eq!(field.default, Some(json!("/dev/ttyUSB0")));
        let err = check("insteon", json!({"serial_port": "/etc/passwd"})).unwrap_err();
        assert_eq!(err.field, "serial_port");
        let none = validate_values(
            &insteon,
            &values(json!({})),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &FormContext { local_cidrs: &local(), serial_ports: &[] },
        );
        assert_eq!(none.unwrap_err().message, "Choose the serial port the device is plugged into.");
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
        let group = serde_json::to_value(spec("wled").unwrap().fields[0].form_field()).unwrap();
        assert_eq!(group["kind"], "group");
        assert_eq!(group["max_items"], 32);
        assert_eq!(group["add_label"], ADD_ANOTHER_LABEL);
        assert_eq!(group["fields"][0]["key"], "name");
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
        let missing = check("ha_bridge", json!({"host":"192.168.1.40"}));
        assert_eq!(missing.unwrap_err().field, "token");
        let saved: BTreeSet<String> = ["token".to_string()].into_iter().collect();
        let current: BTreeMap<String, Value> = [("host".to_string(), json!("192.168.1.40"))].into_iter().collect();
        let ok = check_with("ha_bridge", json!({"port": 8124}), &current, &saved).unwrap();
        assert!(ok.secrets.is_empty());
        assert_eq!(ok.str("host"), Some("192.168.1.40"));
        assert_eq!(ok.toggle("watch_only"), Some(true));
        let with_secret = check("ha_bridge", json!({"host":"192.168.1.40","token":"abc"})).unwrap();
        assert!(!with_secret.values.contains_key("token"));
        assert!(!format!("{with_secret:?}").contains("abc"));
        let code = check("homekit_controller", json!({"host":"192.168.1.60","port":5001,"setup_code":"1234"}));
        assert_eq!(code.unwrap_err().field, "setup_code");
    }

    #[test]
    fn solar_meter_transports_round_trip_and_reject_non_concrete_topics() {
        let checked = check("solar", json!({"devices": [
            {"name": "Bridge", "host": "192.168.1.70", "dialect": "dsmr", "port": 2323},
            {"name": "Meter", "dialect": "dsmr", "transport": "mqtt", "topic": "han/Raw"}
        ]})).unwrap();
        let section = build_section("solar", &checked, &BTreeMap::new(), true, &ctx(false)).unwrap();
        let file = render_managed_file("solar", section, &BTreeMap::new());
        let raw = format!("{}{}", base("/tmp/catalog-test", false), file);
        assert!(crate::config::DaemonConfig::from_toml_str(&raw).is_err());
        let raw = format!("{raw}\n[mqtt]\nenabled = true\nhost = \"127.0.0.1\"\n");
        let config = crate::config::DaemonConfig::from_toml_str(&raw).unwrap();
        assert_eq!(values_from_config("solar", &config).unwrap().values["devices"], json!([
            {"name": "bridge", "host": "192.168.1.70", "dialect": "dsmr", "port": 2323, "transport": "tcp"},
            {"name": "meter", "dialect": "dsmr", "transport": "mqtt", "topic": "han/Raw"}
        ]));
        for bad in ["", "han/#", "+/Raw", "$share/g/han/Raw"] {
            assert!(crate::config::DaemonConfig::from_toml_str(&raw.replace("han/Raw", bad)).is_err());
        }
        assert!(crate::config::DaemonConfig::from_toml_str(&raw.replace("127.0.0.1", "8.8.8.8")).is_err());
        assert!(crate::config::DaemonConfig::from_toml_str(&raw.replace("dsmr", "sunspec")).is_err());
    }

    /// Every list item with a type (a select) of every integration: each field that belongs to
    /// one type says so, and an item of each type is taken with only its own type's fields,
    /// while a field of another type is refused by name.
    #[test]
    fn every_type_asks_only_for_its_own_fields() {
        let mut typed = Vec::new();
        for id in addable_ids() {
            let spec = spec(id).expect("listed");
            for group in spec.fields.iter().filter(|field| field.kind == FieldKind::Group) {
                let Some(select) = group.items.iter().find(|item| item.kind == FieldKind::Select && !item.serial_ports) else {
                    continue;
                };
                typed.push(id);
                for field in group.items {
                    if field.help.starts_with("Only for") {
                        assert!(field.only_when.is_some(), "{id}: {} says it is only for one type but does not say which", field.key);
                    }
                    if let Some((on, option)) = field.only_when {
                        let select = group.items.iter().take_while(|f| f.key != field.key)
                            .find(|f| f.key == on && f.kind == FieldKind::Select)
                            .unwrap_or_else(|| panic!("{id}: {} must follow its controlling select", field.key));
                        assert!(select.options.iter().any(|(value, _)| *value == option), "{id}: {} names no type", field.key);
                    }
                }
                for (option, label) in select.options {
                    let belongs = |field: &FieldSpec| field.only_when.is_none_or(|(key, only)| {
                        let parent = group.items.iter().find(|f| f.key == key).unwrap();
                        only == if key == select.key { *option } else { parent.options[0].0 }
                    });
                    // The fewest values an item of this type takes: its required fields.
                    let mut item = serde_json::Map::new();
                    for field in group.items {
                        let value = match (field.key, field.kind) {
                            (_, FieldKind::Select) if field.key == select.key => json!(option),
                            ("name", _) => json!("Unit"),
                            (_, FieldKind::Host) => json!("192.168.1.50"),
                            (_, FieldKind::Select) => json!(field.options[0].0),
                            ("glob", _) => json!("/meter/**"),
                            ("path", _) => json!("/home/door"),
                            ("url", _) => json!("http://192.168.1.50"),
                            ("local_key", _) => json!("0123456789abcdef"),
                            ("access_code", _) => json!("12345678"),
                            (_, FieldKind::Secret | FieldKind::Text) => json!("x1"),
                            (_, FieldKind::Number) => json!(field.default_number.unwrap_or(1.0)),
                            (_, FieldKind::Toggle) => json!(false),
                            _ => continue,
                        };
                        if field.required && belongs(field) {
                            item.insert(field.key.to_string(), value);
                            // A secret sealed with a user name is given with it.
                            if let Seal::WithUser(user) = field.seal {
                                item.insert(user.to_string(), json!("someone"));
                            }
                        }
                    }
                    let mut form = sample(id);
                    if id == "notify" && *option == "webhook" {
                        item.insert("secret".into(), json!("test-signing-key"));
                    }
                    if id == "alarm" && matches!(*option, "smoke" | "leak" | "co") {
                        item.insert("zone".into(), json!("twenty_four_hour_safety"));
                    }
                    form[group.key] = json!([item]);
                    let taken = check(id, form.clone());
                    assert!(taken.is_ok(), "{id}: a {label} with only its required fields was refused: {:?}", taken.err().map(|e| e.message));
                    for other in group.items.iter().filter(|field| !belongs(field)) {
                        let mut wrong = item.clone();
                        wrong.insert(other.key.to_string(), json!("x1"));
                        form[group.key] = json!([wrong]);
                        let refused = check(id, form.clone())
                            .err()
                            .unwrap_or_else(|| panic!("{id}: a {label} took {}", other.key));
                        assert_eq!(refused.field, format!("{}.0.{}", group.key, other.key), "{id}");
                    }
                }
            }
        }
        for id in ["frigate", "tv", "solar", "tplink"] {
            assert!(typed.contains(&id), "{id} was not walked: {typed:?}");
        }
        let only = |id: &str, key: &str| spec(id).unwrap().field_at(&format!("devices.x.{key}")).unwrap().only_when;
        assert_eq!(only("tv", "key"), Some(("brand", "bravia")));
        assert_eq!(only("solar", "token"), Some(("dialect", "envoy")));
        assert_eq!(only("tplink", "email"), Some(("transport", "klap")));
        assert_eq!(only("tplink", "password"), Some(("transport", "klap")));
    }

    /// A password that only works with a user name is never taken alone and dropped: in every
    /// form where a password goes with a user name, giving the password without it is refused
    /// on the user name, saying why.
    #[test]
    fn a_password_without_the_user_name_it_needs_is_refused_in_every_form() {
        let mut walked = Vec::new();
        for id in addable_ids() {
            let spec = spec(id).expect("listed");
            let fields: Vec<(Option<&FieldSpec>, &FieldSpec)> = spec
                .fields
                .iter()
                .flat_map(|field| match field.kind {
                    FieldKind::Group => field.items.iter().map(|item| (Some(field), item)).collect::<Vec<_>>(),
                    _ => vec![(None, field)],
                })
                .collect();
            for (group, field) in &fields {
                let user = fields.iter().find(|(other_group, other)| {
                    other_group.map(|g| g.key) == group.map(|g| g.key) && other.key == "username" && other.kind == FieldKind::Text
                });
                if field.key != "password" || user.is_none() || matches!(field.seal, Seal::WithUser(_)) {
                    continue;
                }
                assert_eq!(field.needs, Some("username"), "{id}: {} goes with a user name but does not say so", field.key);
                walked.push(id);
                let mut raw = sample(id);
                let (target, prefix) = match group {
                    Some(group) => (&mut raw[group.key][0], format!("{}.0.", group.key)),
                    None => (&mut raw, String::new()),
                };
                let target = target.as_object_mut().unwrap();
                target.remove("username");
                target.insert(field.key.to_string(), json!("pw"));
                let refused = check(id, raw).err().unwrap_or_else(|| panic!("{id}: a password without a user name was taken"));
                assert_eq!(refused.field, format!("{prefix}username"), "{id}");
                assert_eq!(refused.message, PASSWORD_NEEDS_USER_MESSAGE, "{id}");
            }
        }
        for id in ["camera", "mqtt", "zigbee"] {
            assert!(walked.contains(&id), "{id} was not walked: {walked:?}");
        }
    }

    /// Integrations are added from the app and from the command line alike, and the hub
    /// cannot tell which: the saved file never says only the app saved it.
    #[test]
    fn the_saved_file_names_both_ways_it_is_written() {
        let section = build_section("sun", &check("sun", sample("sun")).unwrap(), &BTreeMap::new(), true, &ctx(false)).unwrap();
        let file = render_managed_file("sun", section, &BTreeMap::new());
        let header: Vec<&str> = file.lines().take_while(|line| line.starts_with('#')).collect();
        assert_eq!(
            header,
            [
                "# Saved by the hub when this integration was set up from the Wrath app or the wrath",
                "# command. Change it there, or remove this file and add the same section to wrath.toml",
                "# to manage it there.",
            ]
        );
        assert!(crate::managed::problem_text(&crate::config::ConfigError::Validation("x".into()))
            .starts_with("The settings saved from the app or the wrath command could not be used"));
    }

    #[test]
    fn a_label_inside_a_sentence_keeps_the_capitals_of_a_name() {
        let lamp = json!({"devices": [{"name": "Lamp", "host": "192.168.1.24", "kind": "bulb", "transport": "klap", "password": "pw"}]});
        assert_eq!(check("tplink", lamp).unwrap_err().message, "Enter the TP-Link account email too.");
        let door = json!({"devices": [{"name": "Door", "host": "192.168.1.98", "backend": "reolink", "password": "pw"}]});
        assert_eq!(check("frigate", door).unwrap_err().message, "Enter the user name too.");
    }

    #[test]
    fn a_sample_setup_code_is_refused_and_says_why() {
        for sample in ["123-45-678", "031-45-154", "111-11-111", "12345678"] {
            let refused = check("homekit_controller", json!({"host":"192.168.1.60","port":5001,"setup_code": sample}));
            assert_eq!(refused.unwrap_err().message, SAMPLE_SETUP_CODE_MESSAGE, "{sample:?}");
        }
    }

    #[test]
    fn a_setup_code_is_taken_with_or_without_its_dashes() {
        for typed in ["48291375", "482-91-375", " 482 91 375 "] {
            let checked = check("homekit_controller", json!({"host":"192.168.1.60","port":5001,"setup_code": typed}))
                .unwrap_or_else(|err| panic!("{typed:?} was refused: {}", err.message));
            assert_eq!(checked.secrets["setup_code"].as_str(), "482-91-375", "{typed:?}");
        }
        for wrong in ["4829137", "482913755", "482-913-75", "48291a75"] {
            let refused = check("homekit_controller", json!({"host":"192.168.1.60","port":5001,"setup_code": wrong}));
            assert_eq!(refused.unwrap_err().message, "Enter the 8-digit setup code, like 482-91-375 or 48291375.", "{wrong:?}");
        }
    }

    #[test]
    fn mqtt_setup_inherits_discovery_prefix_and_file_overrides_win() {
        let mqtt = check("mqtt", json!({"host":"127.0.0.1"})).unwrap();
        let section = build_section("mqtt", &mqtt, &BTreeMap::new(), true, &ctx(false)).unwrap();
        let file = render_managed_file("mqtt", section, &BTreeMap::new());
        let config = format!("{}{file}", base("wrath-data", false));
        for (setting, expected) in [
            ("", "homeassistant"),
            ("discovery_prefix = \"wrath\"", "wrath"),
            ("discovery_prefix = \"house/devices\"", "house/devices"),
        ] {
            let parsed = crate::config::DaemonConfig::from_toml_str(&format!("{config}\n{setting}")).unwrap();
            assert_eq!(parsed.mqtt.unwrap().discovery_prefix, expected);
        }
    }

    #[test]
    fn sections_pin_the_address_and_never_hold_a_secret() {
        let mqtt = check("mqtt", json!({"host":"192.168.1.20","username":"wrath","password":"hunter2"})).unwrap();
        let handles: BTreeMap<String, String> = [("password".to_string(), "secret://adapters/mqtt/mqtt.x.password".to_string())].into_iter().collect();
        let section = build_section("mqtt", &mqtt, &handles, true, &ctx(false)).unwrap();
        let file = render_managed_file("mqtt", section, &BTreeMap::new());
        assert!(file.contains("[mqtt]"));
        assert!(file.contains("allowed_cidrs = [\"192.168.1.20/32\"]"));
        assert!(file.contains("password = \"secret://adapters/mqtt/mqtt.x.password\""));
        assert!(!file.contains("hunter2"));

        let named = check("zwave", json!({"host":"zwave.local","port":3000})).unwrap();
        let zwave = build_section("zwave", &named, &BTreeMap::new(), true, &ctx(false)).unwrap();
        assert_eq!(zwave["server_url"].as_str(), Some("ws://zwave.local:3000"));
        assert_eq!(zwave["allowed_cidrs"].as_array().map(Vec::len), Some(local().len()));

        let ha = check("ha_bridge", json!({"host":"192.168.1.40","token":"t","watch_only":false})).unwrap();
        let forced = build_section("ha_bridge", &ha, &handles_for("ha_bridge", &ha), true, &ctx(true)).unwrap();
        assert_eq!(forced["read_only"].as_bool(), Some(true));
    }

    #[test]
    fn an_ev_charger_form_asks_for_the_user_name_and_password_its_web_page_needs() {
        // The charger's web page signs in with a user name and a password; the form asks for
        // each in its own field and seals them as the pair the integration reads.
        let ev = spec("ev").unwrap();
        let user = ev.field_at("devices.driveway.username").expect("a user name field");
        assert_eq!(user.kind, FieldKind::Text);
        assert!(user.feeds_secret, "the user name is kept with the password, not in the file");
        let checked = check(
            "ev",
            json!({"devices": [{"name": "Driveway", "host": "192.168.1.75", "username": "admin", "password": "evpass"}]}),
        )
        .unwrap();
        let sealed = secret_value(&ev, "devices.driveway.password", &checked).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&sealed).unwrap(),
            json!({"username": "admin", "password": "evpass"})
        );
        // A password on its own is asked to come with its user name, before anything is saved.
        let half = check("ev", json!({"devices": [{"name": "Driveway", "host": "192.168.1.75", "password": "evpass"}]}));
        assert_eq!(half.unwrap_err().field, "devices.0.username");
        // A charger with no password needs neither.
        assert!(check("ev", sample("ev")).unwrap().secrets.is_empty());
    }

    #[test]
    fn a_bambu_access_code_the_printer_cannot_have_is_refused_when_it_is_added() {
        let printer = |code: &str| {
            json!({"devices": [{"name": "X1", "host": "192.168.1.96", "serial": "01S00A000000001", "access_code": code}]})
        };
        assert!(check("bambu", printer("1a2B3c4D")).is_ok());
        for code in ["secret-1", "1234567", "123456789", "1234 678"] {
            let err = check("bambu", printer(code)).unwrap_err();
            assert_eq!(err.field, "devices.0.access_code", "{code}");
            assert_eq!(err.message, BAMBU_ACCESS_CODE_MESSAGE, "{code}");
        }
    }

    #[test]
    fn a_tuya_local_key_is_taken_as_the_device_shows_it_and_checked_when_it_is_added() {
        let device = |key: &str| {
            json!({"devices": [{"name": "Hall plug", "host": "192.168.1.95", "device_id": "bf1234567890abc", "local_key": key, "version": "3.4"}]})
        };
        for key in ["0123456789abcdef", "a#b'c<d|e{f}g~h1", "0123456789abcdef0123456789abcdef"] {
            let checked = check("tuya", device(key)).unwrap_or_else(|err| panic!("{key}: {err:?}"));
            let sealed = secret_value(&spec("tuya").unwrap(), "devices.hall-plug.local_key", &checked).unwrap();
            assert!(wrath_adapter_tuya::session::parse_local_key(&sealed).is_some(), "{key}");
        }
        for bad in ["k", "0123456789abcde", "0123456789abcdef0"] {
            let err = check("tuya", device(bad)).unwrap_err();
            assert_eq!(err.field, "devices.0.local_key", "{bad}");
            assert_eq!(err.message, "Enter the 16-character local key, exactly as the Tuya developer site shows it.");
        }
    }

    #[test]
    fn a_frigate_secret_belongs_to_the_type_it_was_saved_for() {
        let frigate = spec("frigate").unwrap();
        let token = frigate.field_at("devices.nvr.token").expect("a Frigate server has its own token field");
        assert_eq!(token.kind, FieldKind::Secret);
        let reolink = |name: &str| json!({"name": name, "host": "192.168.1.98", "backend": "reolink"});
        let server = |name: &str| json!({"name": name, "host": "192.168.1.98", "backend": "frigate"});

        // A Reolink camera with its saved sign-in becomes a Frigate server: the sign-in is not
        // carried over, and the section does not point at it.
        let saved: BTreeSet<String> = ["devices.door.password".to_string()].into();
        let current: BTreeMap<String, Value> = [("devices".to_string(), json!([reolink("door")]))].into();
        let changed = check_with("frigate", json!({"devices": [server("Door")]}), &current, &saved).unwrap();
        assert!(!secret_in_use("devices.door.password", &changed), "a Reolink password is never a Frigate token");
        let handles: BTreeMap<String, String> =
            [("devices.door.password".to_string(), "secret://frigate-door-password".to_string())].into();
        let section = build_section("frigate", &changed, &handles, true, &ctx(false)).unwrap();
        assert!(section["sources"][0].get("secret_handle").is_none(), "{section:?}");

        // A Frigate server's token is used only while it is a Frigate server.
        let with_token = check("frigate", json!({"devices": [{"name": "NVR", "host": "192.168.1.97", "backend": "frigate", "token": "t"}]})).unwrap();
        let handles = handles_for("frigate", &with_token);
        let section = build_section("frigate", &with_token, &handles, true, &ctx(false)).unwrap();
        assert_eq!(section["sources"][0]["secret_handle"].as_str(), Some("secret://frigate-nvr-token"));

        // Changing back to Reolink asks for its sign-in again.
        let saved: BTreeSet<String> = ["devices.door.token".to_string()].into();
        let current: BTreeMap<String, Value> = [("devices".to_string(), json!([server("door")]))].into();
        let back = check_with("frigate", json!({"devices": [reolink("Door")]}), &current, &saved);
        assert_eq!(back.unwrap_err().field, "devices.0.password");
        let back = check_with("frigate", json!({"devices": [reolink("Door")]}), &current, &saved);
        assert!(back.is_err());

        // A secret typed for the other type is refused rather than saved where it does nothing.
        let wrong = check("frigate", json!({"devices": [{"name": "NVR", "host": "192.168.1.97", "backend": "frigate", "username": "admin", "password": "pw"}]}));
        let wrong = wrong.unwrap_err();
        assert_eq!(wrong.field, "devices.0.username");
        assert_eq!(wrong.message, "Leave the user name empty: it is only for the Reolink camera type.");
        let wrong = check("frigate", json!({"devices": [{"name": "Door", "host": "192.168.1.98", "backend": "reolink", "username": "admin", "password": "pw", "token": "t"}]}));
        assert_eq!(wrong.unwrap_err().field, "devices.0.token");
    }

    #[test]
    fn catalog_words_follow_the_copy_rules() {
        let mut texts: Vec<String> = Vec::new();
        for id in catalog_ids() {
            let spec = spec(id).unwrap();
            texts.push(spec.summary.to_string());
            texts.push(spec.config_file_reason().to_string());
            for field in spec.fields.iter().chain(spec.fields.iter().flat_map(|field| field.items.iter())) {
                texts.push(field.label.to_string());
                texts.push(field.help.to_string());
                texts.extend(field.options.iter().map(|(_, label)| (*label).to_string()));
            }
            for step in spec.steps {
                texts.push(step.title.to_string());
                texts.push(step.message.to_string());
            }
        }
        for id in crate::integrations::INTEGRATION_IDS {
            texts.extend(hub_part_reason(id).map(str::to_string));
        }
        for text in texts {
            assert!(!text.contains('\u{2014}') && !text.contains('\u{00B7}') && !text.contains('!'), "{text}");
            assert!(!crate::integrations::reads_internal(&text) || text.contains("wrath.toml"), "{text}");
            let lower = text.to_ascii_lowercase();
            for banned in ["adapter", "daemon", "principal", " flow", "thing"] {
                assert!(!lower.contains(banned), "{text}");
            }
        }
    }

    /// Saves `checked` the way the hub does (its section and the names as typed, in one file)
    /// and reads the settings back as the settings screen gets them.
    fn saved_again(id: &str, checked: &Validated) -> (SavedValues, toml::Table) {
        saved_again_with(id, checked, &BTreeMap::new())
    }

    /// [`saved_again`], keeping the secrets saved before (`kept`, by key) as the hub does.
    fn saved_again_with(id: &str, checked: &Validated, kept: &BTreeMap<String, String>) -> (SavedValues, toml::Table) {
        let mut handles = kept.clone();
        handles.extend(handles_for(id, checked));
        let mut section = build_section(id, checked, &handles, true, &ctx(false)).unwrap_or_else(|| panic!("{id}: no section"));
        if let Some(toml::Value::Array(printers)) = section.get_mut("printers") {
            // The add flow pins each printer's certificate (`cert_pin`).
            for printer in printers.iter_mut().filter_map(toml::Value::as_table_mut) {
                printer.insert("pinned_cert_sha256".into(), toml::Value::String("ab".repeat(32)));
            }
        }
        let file = render_managed_file(id, section.clone(), &checked.names);
        let (only_section, names) = crate::managed::split_names(&file).unwrap_or_else(|err| panic!("{id}: {err}\n{file}"));
        let config = crate::config::DaemonConfig::from_toml_str(&format!("{}{only_section}", base("/tmp/catalog-test", false)))
            .unwrap_or_else(|err| panic!("{id}: {err}\n{file}"));
        let mut saved = values_from_config(id, &config).unwrap_or_else(|| panic!("{id}: no read-back"));
        with_typed_names(&mut saved, &names);
        (saved, section)
    }

    /// The integrations whose form is a list of named devices, with that list's key.
    fn named_lists() -> Vec<(&'static str, &'static str)> {
        addable_ids()
            .filter_map(|id| {
                let spec = spec(id)?;
                let group = spec.fields.iter().find(|field| field.kind == FieldKind::Group)?;
                group.items.iter().any(|item| item.key == "name").then_some((id, group.key))
            })
            .collect()
    }

    /// Every list integration keeps the names its devices were given exactly as typed, in any
    /// script; only the id the hub keeps them by is simplified.
    #[test]
    fn every_list_keeps_device_names_exactly_as_typed() {
        let lists = named_lists();
        for id in ["wled", "shelly", "camera", "frigate", "helpers", "tuya"] {
            assert!(lists.iter().any(|(listed, _)| *listed == id), "{id} is not a named list: {lists:?}");
        }
        for (id, group) in lists {
            let mut raw = sample(id);
            let items = raw[group].as_array_mut().unwrap();
            items[0]["name"] = json!("Café Strip");
            if items.len() > 1 {
                items[1]["name"] = json!("غرفة");
            }
            let count = items.len();
            let checked = check(id, raw).unwrap_or_else(|err| panic!("{id}: {err:?}"));
            let (saved, _) = saved_again(id, &checked);
            let shown: Vec<&str> = saved.values[group].as_array().unwrap().iter().map(|item| item["name"].as_str().unwrap()).collect();
            let typed = ["Café Strip", "غرفة"];
            assert_eq!(shown, typed[..count], "{id}: {:?}", saved.values);
            let ids: Vec<&str> = saved.values[group].as_array().unwrap().iter().map(|item| item["id"].as_str().unwrap()).collect();
            assert_eq!(ids[0], "cafe-strip", "{id}");
            // The settings pass the form again unchanged.
            let secrets: BTreeSet<String> = saved.secrets.iter().filter(|(_, saved)| **saved).map(|(key, _)| key.clone()).collect();
            let again = check_with(id, json!({}), &saved.values, &secrets).unwrap_or_else(|err| panic!("{id}: {err:?}"));
            assert_eq!(again.values, checked.values, "{id}");
            assert_eq!(again.names, checked.names, "{id}");
        }
    }

    /// A device renamed in its integration's list is the same device: the id its path, its
    /// adapter and its saved secrets are kept by does not change. The app and the command line
    /// send each device back with its id; a renamed item without one is a different device.
    #[test]
    fn a_device_renamed_in_place_keeps_its_id() {
        for (id, group) in named_lists() {
            let checked = check(id, sample(id)).unwrap_or_else(|err| panic!("{id}: {err:?}"));
            let (saved, section) = saved_again(id, &checked);
            let secrets: BTreeSet<String> = saved.secrets.iter().filter(|(_, saved)| **saved).map(|(key, _)| key.clone()).collect();
            let listed = saved.values[group].as_array().unwrap().clone();
            let first_id = listed[0]["id"].as_str().unwrap().to_string();
            let mut sent = listed.clone();
            sent[0]["name"] = json!("Front Porch");
            let renamed = check_with(id, json!({ group: sent }), &saved.values, &secrets)
                .unwrap_or_else(|err| panic!("{id}: {err:?}"));
            assert_eq!(renamed.items(group)[0]["name"].as_str(), Some(first_id.as_str()), "{id}");
            assert_eq!(renamed.names[&format!("{group}.{first_id}")], "Front Porch", "{id}");
            let kept: BTreeMap<String, String> =
                saved.handles.iter().filter(|(key, _)| secret_in_use(key, &renamed)).map(|(k, v)| (k.clone(), v.clone())).collect();
            let (again, renamed_section) = saved_again_with(id, &renamed, &kept);
            assert_eq!(renamed_section, {
                let mut same = section.clone();
                if id == "adaptive_lighting" {
                    same["zones"][0]["rooms"][0] = toml::Value::String("Front Porch".into());
                }
                if id == "helpers" {
                    same["input_booleans"][0]["name"] = toml::Value::String("Front Porch".into());
                }
                same
            }, "{id}: the rename changed more than the name");
            assert_eq!(again.values[group][0]["name"], json!("Front Porch"), "{id}");
            assert_eq!(again.secrets, saved.secrets, "{id}: a rename changed the saved secrets");
            // Taking a device off and adding a different one is a new device, even when it
            // has the name the first one had before it was renamed.
            let mut sent = listed.clone();
            sent[0]["name"] = json!("Front Porch");
            let mut fresh = sample(id)[group][0].clone();
            fresh["name"] = listed[0]["name"].clone();
            if let Some(host) = fresh.get_mut("host") {
                *host = json!("192.168.1.120");
            }
            if let Some(mac) = fresh.get_mut("wifi_macs") {
                *mac = json!("00:11:22:33:44:66");
            }
            sent.push(fresh);
            let both = check_with(id, json!({ group: sent }), &saved.values, &secrets).unwrap_or_else(|err| panic!("{id}: {err:?}"));
            let ids: Vec<&str> = both.items(group).iter().map(|item| item["name"].as_str().unwrap()).collect();
            assert_eq!(ids[0], first_id, "{id}");
            assert_ne!(*ids.last().unwrap(), first_id, "{id}: a new device took the renamed one's id");
        }
    }}
