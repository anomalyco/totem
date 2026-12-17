//! Pure Zigbee2MQTT bridge consumer: topics in, [`ThingDelta`]s out; commands in, publish
//! frames out.
//!
//! Nothing in this module opens a socket, reads a clock, takes a lock, spawns a task or
//! touches the host runtime. [`ZigbeeCodec::decode_frame`] is a function from
//! `(state, frame)` to `(next state, deltas)` and [`ZigbeeCodec::encode_command`] is a
//! function from `(state, key, command)` to the publish frame that performs it, so a
//! recorded bridge capture replays to exactly the same deltas as a live one.
//!
//! # Topic grammar
//!
//! Everything is relative to one configured topic prefix (the bridge default is
//! `zigbee2mqtt`):
//!
//! | Topic | Meaning |
//! | --- | --- |
//! | `<prefix>/bridge/state` | bridge availability (`online` / `offline`) |
//! | `<prefix>/bridge/devices` | the device inventory, with each device's `exposes` |
//! | `<prefix>/<friendly_name>` | one device state document |
//! | `<prefix>/<friendly_name>/availability` | one device's availability |
//! | `<prefix>/zcl/<cluster>/<device>` | one native ZCL frame, `cluster` as four hex digits |
//!
//! Any other topic — including one carrying an MQTT wildcard, an empty segment or a deeper
//! path — is [`InboundTopic::Ignored`] and produces no delta at all.
//!
//! # Thing layout
//!
//! One device owns one thing per capability, keyed `<slug>/<capability>` under the adapter's
//! owned prefix, plus `<slug>/availability`. Keys are built from [`slugify`] of the bridge's
//! friendly name, so no bridge-supplied string ever reaches a key unfiltered, and each thing
//! advertises exactly one schema — which is what lets a `lock@1`, `cover@1` or `blind@1`
//! thing be pinned on its own.
//!
//! # Honest state
//!
//! A capability thing is only upserted once the device has actually reported something for
//! it: a discovered device with no state document yet contributes its availability thing and
//! nothing else. A cover with neither a position nor a state word publishes nothing rather
//! than a guessed position, and a lock state this adapter cannot classify publishes nothing
//! rather than "unlocked".
//!
//! # Bounds
//!
//! Every input is bounded before it is parsed: topic and payload size, device count, exposes
//! per device, expose nesting, state fields, and slug length. Exceeding a bound is either an
//! error (an oversized payload is a transport fault) or a deterministic truncation (too many
//! devices in one inventory), never an unbounded allocation.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use wrath_adapter_sdk::pure::{AlgebraError, SchemaTag, StreamAdapter, ThingDelta, ThingKey};

use super::zcl::{self, IasZoneKind};

/// Schema tag of a switchable state thing (`{"on": <bool>}`).
pub const SWITCH_SCHEMA_TAG: &str = "switch@1";
/// Schema tag of a normalized brightness thing (`{"level": 0.0..=1.0}`).
pub const BRIGHTNESS_SCHEMA_TAG: &str = "brightness@1";
/// Schema tag of a colour thing (`{"hue": 0..=360, "saturation": 0.0..=1.0}`).
pub const COLOR_SCHEMA_TAG: &str = "color@1";
/// Schema tag of a colour-temperature thing (`{"kelvin": <u32>, "mireds": <u32>}`).
pub const COLOR_TEMP_SCHEMA_TAG: &str = "color_temp@1";
/// Schema tag of a metered outlet thing (`{"on": <bool>, "in_use": <bool>}`).
pub const OUTLET_SCHEMA_TAG: &str = "outlet@1";
/// Schema tag of an instantaneous power thing (`{"watts": <f64>}`).
pub const POWER_SCHEMA_TAG: &str = "power@1";
/// Schema tag of a cumulative energy thing (`{"kwh": <f64>, "cumulative": <bool>}`).
pub const ENERGY_SCHEMA_TAG: &str = "energy@1";
/// Schema tag of a lock thing (`{"locked": <bool>, "state": <word>}`), safety-critical.
pub const LOCK_SCHEMA_TAG: &str = "lock@1";
/// Schema tag of a blind thing, safety-critical.
pub const BLIND_SCHEMA_TAG: &str = "blind@1";
/// Schema tag of a cover thing, safety-critical.
pub const COVER_SCHEMA_TAG: &str = "cover@1";
/// Schema tag of a thermostat thing.
pub const THERMOSTAT_SCHEMA_TAG: &str = "thermostat@1";
/// Schema tag of a contact thing (`{"open": <bool>}`).
pub const CONTACT_SCHEMA_TAG: &str = "contact@1";
/// Schema tag of a motion thing (`{"detected": <bool>}`).
pub const MOTION_SCHEMA_TAG: &str = "motion@1";
/// Schema tag of an occupancy thing (`{"occupied": <bool>}`).
pub const OCCUPANCY_SCHEMA_TAG: &str = "occupancy@1";
/// Schema tag of a temperature thing (`{"celsius": <f64>}`).
pub const TEMPERATURE_SCHEMA_TAG: &str = "temperature@1";
/// Schema tag of a humidity thing (`{"percent": <f64>}`).
pub const HUMIDITY_SCHEMA_TAG: &str = "humidity@1";
/// Schema tag of an illuminance thing (`{"lux": <f64>}`).
pub const ILLUMINANCE_SCHEMA_TAG: &str = "illuminance@1";
/// Schema tag of a water-leak thing (`{"detected": <bool>}`).
pub const LEAK_SCHEMA_TAG: &str = "leak@1";
/// Schema tag of a smoke thing (`{"detected": <bool>}`).
pub const SMOKE_SCHEMA_TAG: &str = "smoke@1";
/// Schema tag of a carbon-monoxide thing (`{"detected": <bool>}`).
pub const CO_SCHEMA_TAG: &str = "co@1";
/// Schema tag of a battery thing (`{"level": <f64>, "low": <bool>}`).
pub const BATTERY_SCHEMA_TAG: &str = "battery@1";
/// Schema tag of a stateless button event (`{"action": <word>}`).
pub const BUTTON_SCHEMA_TAG: &str = "button@1";
/// Schema tag of an availability thing (`{"status": "up" | "down"}`).
pub const AVAILABILITY_SCHEMA_TAG: &str = "availability@1";

/// Largest number of devices this codec tracks.
pub const MAX_DEVICES: usize = 256;
/// Largest number of exposes read from one device document.
pub const MAX_EXPOSES_PER_DEVICE: usize = 64;
/// Deepest expose nesting followed (`light` and `climate` expose their features nested).
pub const MAX_EXPOSE_DEPTH: usize = 4;
/// Largest accepted topic, in bytes.
pub const MAX_TOPIC_BYTES: usize = 512;
/// Largest accepted payload, in bytes.
pub const MAX_PAYLOAD_BYTES: usize = 262_144;
/// Largest accepted device friendly name, in bytes.
pub const MAX_FRIENDLY_NAME_BYTES: usize = 128;
/// Largest accepted state field name, in bytes.
pub const MAX_FIELD_NAME_BYTES: usize = 64;
/// Largest number of state fields kept per device.
pub const MAX_STATE_FIELDS: usize = 128;
/// Longest slug a friendly name is reduced to.
pub const MAX_SLUG_BYTES: usize = 48;
/// Longest button action word kept.
pub const MAX_ACTION_BYTES: usize = 32;
/// Largest topic prefix accepted, in bytes.
pub const MAX_TOPIC_PREFIX_BYTES: usize = 64;
/// Raw brightness a bridge reports at full output (`brightness` is `0..=254`).
pub const MAX_BRIGHTNESS_RAW: f64 = 254.0;
/// Battery level at or below which a battery thing reports `low`.
pub const LOW_BATTERY_PERCENT: f64 = 20.0;
/// Lowest colour temperature accepted on the command path, in kelvin.
pub const MIN_COLOR_TEMP_KELVIN: f64 = 1_000.0;
/// Highest colour temperature accepted on the command path, in kelvin.
pub const MAX_COLOR_TEMP_KELVIN: f64 = 20_000.0;
/// Lowest mired value accepted on the state and command paths.
pub const MIN_MIREDS: f64 = 50.0;
/// Highest mired value accepted on the state and command paths.
pub const MAX_MIREDS: f64 = 1_000.0;
/// Lowest thermostat setpoint accepted on the command path, in Celsius.
pub const MIN_SETPOINT_CELSIUS: f64 = -50.0;
/// Highest thermostat setpoint accepted on the command path, in Celsius.
pub const MAX_SETPOINT_CELSIUS: f64 = 60.0;

/// One capability a device exposes, and therefore one thing this codec can own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ZigbeeCapability {
    /// A switchable output (`switch@1`).
    Switch,
    /// A dimmable level (`brightness@1`).
    Brightness,
    /// A colour (`color@1`).
    Color,
    /// A colour temperature (`color_temp@1`).
    ColorTemp,
    /// A metered outlet (`outlet@1`).
    Outlet,
    /// Instantaneous power (`power@1`).
    Power,
    /// Accumulated energy (`energy@1`).
    Energy,
    /// A physical lock (`lock@1`, safety-critical).
    Lock,
    /// A blind (`blind@1`, safety-critical).
    Blind,
    /// A cover or barrier (`cover@1`, safety-critical).
    Cover,
    /// A thermostat (`thermostat@1`).
    Thermostat,
    /// A door or window contact (`contact@1`).
    Contact,
    /// A motion sensor (`motion@1`).
    Motion,
    /// An occupancy sensor (`occupancy@1`).
    Occupancy,
    /// A temperature sensor (`temperature@1`).
    Temperature,
    /// A humidity sensor (`humidity@1`).
    Humidity,
    /// An illuminance sensor (`illuminance@1`).
    Illuminance,
    /// A water-leak sensor (`leak@1`).
    Leak,
    /// A smoke sensor (`smoke@1`).
    Smoke,
    /// A carbon-monoxide sensor (`co@1`).
    Co,
    /// A battery reading (`battery@1`).
    Battery,
    /// A stateless button or remote (`button@1`).
    Button,
}

impl ZigbeeCapability {
    /// Every capability, in key order.
    pub const ALL: [ZigbeeCapability; 22] = [
        ZigbeeCapability::Switch,
        ZigbeeCapability::Brightness,
        ZigbeeCapability::Color,
        ZigbeeCapability::ColorTemp,
        ZigbeeCapability::Outlet,
        ZigbeeCapability::Power,
        ZigbeeCapability::Energy,
        ZigbeeCapability::Lock,
        ZigbeeCapability::Blind,
        ZigbeeCapability::Cover,
        ZigbeeCapability::Thermostat,
        ZigbeeCapability::Contact,
        ZigbeeCapability::Motion,
        ZigbeeCapability::Occupancy,
        ZigbeeCapability::Temperature,
        ZigbeeCapability::Humidity,
        ZigbeeCapability::Illuminance,
        ZigbeeCapability::Leak,
        ZigbeeCapability::Smoke,
        ZigbeeCapability::Co,
        ZigbeeCapability::Battery,
        ZigbeeCapability::Button,
    ];

    /// The versioned schema tag this capability's thing advertises.
    #[must_use]
    pub const fn schema_tag(self) -> &'static str {
        match self {
            Self::Switch => SWITCH_SCHEMA_TAG,
            Self::Brightness => BRIGHTNESS_SCHEMA_TAG,
            Self::Color => COLOR_SCHEMA_TAG,
            Self::ColorTemp => COLOR_TEMP_SCHEMA_TAG,
            Self::Outlet => OUTLET_SCHEMA_TAG,
            Self::Power => POWER_SCHEMA_TAG,
            Self::Energy => ENERGY_SCHEMA_TAG,
            Self::Lock => LOCK_SCHEMA_TAG,
            Self::Blind => BLIND_SCHEMA_TAG,
            Self::Cover => COVER_SCHEMA_TAG,
            Self::Thermostat => THERMOSTAT_SCHEMA_TAG,
            Self::Contact => CONTACT_SCHEMA_TAG,
            Self::Motion => MOTION_SCHEMA_TAG,
            Self::Occupancy => OCCUPANCY_SCHEMA_TAG,
            Self::Temperature => TEMPERATURE_SCHEMA_TAG,
            Self::Humidity => HUMIDITY_SCHEMA_TAG,
            Self::Illuminance => ILLUMINANCE_SCHEMA_TAG,
            Self::Leak => LEAK_SCHEMA_TAG,
            Self::Smoke => SMOKE_SCHEMA_TAG,
            Self::Co => CO_SCHEMA_TAG,
            Self::Battery => BATTERY_SCHEMA_TAG,
            Self::Button => BUTTON_SCHEMA_TAG,
        }
    }

    /// The key segment this capability's thing lives under.
    #[must_use]
    pub const fn key_segment(self) -> &'static str {
        match self {
            Self::Switch => "switch",
            Self::Brightness => "brightness",
            Self::Color => "color",
            Self::ColorTemp => "color-temp",
            Self::Outlet => "outlet",
            Self::Power => "power",
            Self::Energy => "energy",
            Self::Lock => "lock",
            Self::Blind => "blind",
            Self::Cover => "cover",
            Self::Thermostat => "thermostat",
            Self::Contact => "contact",
            Self::Motion => "motion",
            Self::Occupancy => "occupancy",
            Self::Temperature => "temperature",
            Self::Humidity => "humidity",
            Self::Illuminance => "illuminance",
            Self::Leak => "leak",
            Self::Smoke => "smoke",
            Self::Co => "co",
            Self::Battery => "battery",
            Self::Button => "button",
        }
    }

    /// The capability whose key segment is `segment`, if any.
    #[must_use]
    pub fn from_key_segment(segment: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|capability| capability.key_segment() == segment)
    }

    /// The capability that speaks `tag`, if any.
    #[must_use]
    pub fn from_schema_tag(tag: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|capability| capability.schema_tag() == tag)
    }

    /// Whether this capability's schema is safety-critical.
    ///
    /// Locks and covers actuate a physical barrier, so their schemas are declared
    /// `SafetyClass::Critical` by `crate::schemas`. A blind shades a window and is not a
    /// barrier, so its shared `blind@1` is standard. Alarm *sensors* are deliberately not
    /// critical: they only report, and classifying them as critical would stop a newly
    /// discovered smoke or leak sensor from publishing until a host pinned it.
    #[must_use]
    pub const fn is_critical(self) -> bool {
        matches!(self, Self::Lock | Self::Cover)
    }

    /// Whether a bus command can actuate this capability.
    ///
    /// A reading (temperature, battery, availability) and a stateless button event are never
    /// commandable: a request on such a thing is rejected rather than turned into a publish.
    #[must_use]
    pub const fn is_commandable(self) -> bool {
        matches!(
            self,
            Self::Switch
                | Self::Brightness
                | Self::Color
                | Self::ColorTemp
                | Self::Outlet
                | Self::Lock
                | Self::Blind
                | Self::Cover
                | Self::Thermostat
        )
    }
}

/// The device class a capability set projects, used for documentation and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZigbeeDeviceClass {
    /// A light: a switch plus at least one of brightness, colour or colour temperature.
    Light,
    /// A plug or relay that meters power or energy.
    Plug,
    /// A plain switch or relay.
    Switch,
    /// A lock.
    Lock,
    /// A cover, blind or barrier.
    Cover,
    /// A thermostat.
    Thermostat,
    /// A sensor with no actuator.
    Sensor,
    /// A stateless button or remote.
    Button,
    /// A device that declares nothing this adapter models.
    Unknown,
}

/// Classifies a capability set.
///
/// The order is fixed and total: the first rule that matches wins, so the same capability
/// set always yields the same class.
#[must_use]
pub fn classify(capabilities: &BTreeSet<ZigbeeCapability>) -> ZigbeeDeviceClass {
    let has = |capability: ZigbeeCapability| capabilities.contains(&capability);
    if has(ZigbeeCapability::Lock) {
        return ZigbeeDeviceClass::Lock;
    }
    if has(ZigbeeCapability::Cover) || has(ZigbeeCapability::Blind) {
        return ZigbeeDeviceClass::Cover;
    }
    if has(ZigbeeCapability::Thermostat) {
        return ZigbeeDeviceClass::Thermostat;
    }
    if has(ZigbeeCapability::Color)
        || has(ZigbeeCapability::Brightness)
        || has(ZigbeeCapability::ColorTemp)
    {
        return ZigbeeDeviceClass::Light;
    }
    let metered = has(ZigbeeCapability::Power) || has(ZigbeeCapability::Energy);
    if has(ZigbeeCapability::Outlet) || (metered && has(ZigbeeCapability::Switch)) {
        return ZigbeeDeviceClass::Plug;
    }
    if has(ZigbeeCapability::Switch) {
        return ZigbeeDeviceClass::Switch;
    }
    if has(ZigbeeCapability::Button) {
        return ZigbeeDeviceClass::Button;
    }
    if capabilities.iter().any(|capability| {
        matches!(
            capability,
            ZigbeeCapability::Contact
                | ZigbeeCapability::Motion
                | ZigbeeCapability::Occupancy
                | ZigbeeCapability::Temperature
                | ZigbeeCapability::Humidity
                | ZigbeeCapability::Illuminance
                | ZigbeeCapability::Leak
                | ZigbeeCapability::Smoke
                | ZigbeeCapability::Co
                | ZigbeeCapability::Battery
        )
    }) {
        return ZigbeeDeviceClass::Sensor;
    }
    ZigbeeDeviceClass::Unknown
}

/// One entry of a device's `exposes` array, flattened to the fields this adapter reads.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZigbeeExpose {
    /// The expose `type` (`switch`, `numeric`, `light`, `climate`, `cover`, `lock`, ...).
    pub kind: String,
    /// The expose `name`.
    pub name: String,
    /// The expose `property`, which is the state field the bridge publishes.
    pub property: String,
    /// The expose `access` bit field, as reported.
    pub access: u8,
    /// Nested features of a composite expose (`light`, `climate`, `cover`).
    pub features: Vec<ZigbeeExpose>,
}

/// One device as described by the bridge inventory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BridgeDevice {
    /// The bridge's friendly name, which is also its topic segment.
    pub friendly_name: String,
    /// The IEEE address, when the inventory carries one.
    pub ieee: Option<String>,
    /// The reported model, when the inventory carries one.
    pub model: Option<String>,
    /// The reported vendor, when the inventory carries one.
    pub vendor: Option<String>,
    /// The inventory's own availability flag, when present.
    pub available: Option<bool>,
    /// The device's exposes.
    pub exposes: Vec<ZigbeeExpose>,
}

/// One device this codec tracks.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ZigbeeDevice {
    /// The bridge's friendly name.
    pub friendly_name: String,
    /// The key segment every thing of this device lives under.
    pub slug: String,
    /// The IEEE address, when known.
    pub ieee: Option<String>,
    /// The reported model, when known.
    pub model: Option<String>,
    /// The reported vendor, when known.
    pub vendor: Option<String>,
    /// The capabilities this device declares, plus any its state implies.
    pub capabilities: BTreeSet<ZigbeeCapability>,
    /// The device's own availability, when the bridge reported one.
    pub available: Option<bool>,
    /// The last state fields seen for this device.
    pub fields: BTreeMap<String, Value>,
}

impl ZigbeeDevice {
    /// The class this device projects.
    #[must_use]
    pub fn class(&self) -> ZigbeeDeviceClass {
        classify(&self.capabilities)
    }

    /// Whether the device counts as available.
    ///
    /// A device-level report wins; otherwise the bridge's own state decides; with neither,
    /// the device is treated as available so a bridge that never publishes availability does
    /// not make every thing look dead.
    #[must_use]
    pub fn is_available(&self, bridge_online: Option<bool>) -> bool {
        self.available.or(bridge_online).unwrap_or(true)
    }

    /// Every key this device can own, in a stable order.
    #[must_use]
    pub fn keys(&self) -> Vec<ThingKey> {
        let mut out = Vec::with_capacity(self.capabilities.len() + 1);
        if let Ok(key) = availability_key(&self.slug) {
            out.push(key);
        }
        for capability in &self.capabilities {
            if let Ok(key) = capability_key(&self.slug, *capability) {
                out.push(key);
            }
        }
        out
    }
}

/// Everything the codec remembers between frames.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ZigbeeState {
    /// The bridge's own availability, when it published one.
    pub bridge_online: Option<bool>,
    /// Every tracked device, keyed by friendly name.
    pub devices: BTreeMap<String, ZigbeeDevice>,
    /// The slug assigned to each friendly name, keyed by slug.
    pub slugs: BTreeMap<String, String>,
}

impl ZigbeeState {
    /// The device that owns `slug`, if any.
    #[must_use]
    pub fn device_by_slug(&self, slug: &str) -> Option<&ZigbeeDevice> {
        self.slugs.get(slug).and_then(|name| self.devices.get(name))
    }

    /// How many devices are tracked.
    #[must_use]
    pub fn device_count(&self) -> usize {
        self.devices.len()
    }
}

/// One MQTT message, in either direction.
///
/// An inbound frame carries what the bridge published; an outbound frame is the publish a
/// command encodes to, with `retained` always `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZigbeeFrame {
    /// The full topic.
    pub topic: String,
    /// The payload bytes.
    pub payload: Vec<u8>,
    /// Whether the broker delivered this message as retained.
    pub retained: bool,
}

/// One bus command, as the codec sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZigbeeCommand {
    /// The schema the request arrived on.
    pub schema: SchemaTag,
    /// The request payload.
    pub payload: Value,
}

/// What an inbound topic means to this codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundTopic {
    /// `<prefix>/bridge/state`.
    BridgeState,
    /// `<prefix>/bridge/devices`.
    BridgeDevices,
    /// `<prefix>/<friendly_name>/availability`.
    DeviceAvailability {
        /// The device's friendly name.
        friendly_name: String,
    },
    /// `<prefix>/<friendly_name>`.
    DeviceState {
        /// The device's friendly name.
        friendly_name: String,
    },
    /// `<prefix>/zcl/<cluster>/<device>`.
    NativeZcl {
        /// The cluster the frame belongs to.
        cluster: u16,
        /// The device identifier from the topic.
        device: String,
    },
    /// A topic this codec does not read.
    Ignored,
}

/// The pure codec: one value per configured topic prefix and bound set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZigbeeCodec {
    prefix: String,
    max_devices: usize,
    max_exposes_per_device: usize,
    max_payload_bytes: usize,
}

impl ZigbeeCodec {
    /// Creates a codec for one topic prefix, with the default bounds.
    ///
    /// A trailing `/` on the prefix is trimmed; an empty, over-long or wildcard-carrying
    /// prefix is replaced by the bridge default so a malformed configuration can never widen
    /// the topic grammar.
    #[must_use]
    pub fn new(topic_prefix: impl Into<String>) -> Self {
        let raw = topic_prefix.into();
        let trimmed = raw.trim().trim_matches('/');
        let prefix = if is_safe_topic_segment(trimmed) {
            trimmed.to_string()
        } else {
            "zigbee2mqtt".to_string()
        };
        Self {
            prefix,
            max_devices: MAX_DEVICES,
            max_exposes_per_device: MAX_EXPOSES_PER_DEVICE,
            max_payload_bytes: MAX_PAYLOAD_BYTES,
        }
    }

    /// Overrides the device, expose and payload bounds.
    ///
    /// Every bound is clamped to at least one and at most the crate's own ceiling, so a
    /// configuration can only narrow what this codec accepts.
    #[must_use]
    pub fn with_limits(
        mut self,
        max_devices: usize,
        max_exposes_per_device: usize,
        max_payload_bytes: usize,
    ) -> Self {
        self.max_devices = max_devices.clamp(1, MAX_DEVICES);
        self.max_exposes_per_device = max_exposes_per_device.clamp(1, MAX_EXPOSES_PER_DEVICE);
        self.max_payload_bytes = max_payload_bytes.clamp(1, MAX_PAYLOAD_BYTES);
        self
    }

    /// The normalized topic prefix.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// The device bound in force.
    #[must_use]
    pub fn max_devices(&self) -> usize {
        self.max_devices
    }

    /// The expose bound in force.
    #[must_use]
    pub fn max_exposes_per_device(&self) -> usize {
        self.max_exposes_per_device
    }

    /// The payload bound in force.
    #[must_use]
    pub fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }

    /// The MQTT topic filters a host transport must subscribe to.
    ///
    /// These are derived from the prefix alone, so a host never has to know the grammar.
    #[must_use]
    pub fn subscription_filters(&self) -> Vec<String> {
        let prefix = &self.prefix;
        vec![
            format!("{prefix}/bridge/state"),
            format!("{prefix}/bridge/devices"),
            format!("{prefix}/+"),
            format!("{prefix}/+/availability"),
            format!("{prefix}/zcl/+/+"),
        ]
    }

    /// The topic a command for `friendly_name` publishes to.
    #[must_use]
    pub fn set_topic(&self, friendly_name: &str) -> String {
        format!("{}/{}/set", self.prefix, friendly_name)
    }

    /// Folds one inbound frame into the next state and the deltas it implies.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Decode`] for a frame this codec cannot use: an oversized topic or
    /// payload, a payload that is not the JSON shape the topic promises, an availability
    /// word that is neither `online` nor `offline`, or a native frame the ZCL decoder
    /// rejects.
    pub fn decode_frame(
        &self,
        state: &ZigbeeState,
        frame: ZigbeeFrame,
    ) -> Result<(ZigbeeState, Vec<ThingDelta>), AlgebraError> {
        if frame.topic.len() > MAX_TOPIC_BYTES {
            return Err(decode_error(format!(
                "topic of {} bytes exceeds the {MAX_TOPIC_BYTES} byte limit",
                frame.topic.len()
            )));
        }
        if frame.payload.len() > self.max_payload_bytes {
            return Err(decode_error(format!(
                "payload of {} bytes exceeds the {} byte limit",
                frame.payload.len(),
                self.max_payload_bytes
            )));
        }

        let mut next = state.clone();
        let deltas = match classify_topic(&self.prefix, &frame.topic) {
            InboundTopic::Ignored => Vec::new(),
            InboundTopic::BridgeState => {
                next.bridge_online = Some(parse_availability_payload(&frame.payload)?);
                let mut out = Vec::with_capacity(next.devices.len());
                for device in next.devices.values() {
                    out.extend(device_upserts(device, next.bridge_online));
                }
                out
            }
            InboundTopic::BridgeDevices => self.apply_inventory(&mut next, &frame.payload)?,
            InboundTopic::DeviceAvailability { friendly_name } => {
                let online = parse_availability_payload(&frame.payload)?;
                match next.devices.get_mut(&friendly_name) {
                    Some(device) => {
                        device.available = Some(online);
                        device_upserts(device, next.bridge_online)
                    }
                    None => Vec::new(),
                }
            }
            InboundTopic::DeviceState { friendly_name } => {
                let mut fields = parse_state_payload(&frame.payload)?;
                if frame.retained {
                    fields.remove("action");
                }
                self.apply_fields(&mut next, &friendly_name, fields)
            }
            InboundTopic::NativeZcl { cluster, device } => {
                let reports = zcl::decode_cluster_frame(cluster, &frame.payload)
                    .map_err(|err| decode_error(err.to_string()))?;
                let zone_kind = next.devices.get(&device).and_then(ias_zone_kind_for);
                let fields: BTreeMap<String, Value> = zcl::reports_to_fields(&reports, zone_kind)
                    .into_iter()
                    .map(|(name, value)| (name.to_string(), value))
                    .collect();
                if fields.is_empty() {
                    Vec::new()
                } else {
                    self.apply_fields(&mut next, &device, fields)
                }
            }
        };

        Ok((next, deltas))
    }

    /// Replaces the tracked inventory with one `bridge/devices` document.
    fn apply_inventory(
        &self,
        next: &mut ZigbeeState,
        payload: &[u8],
    ) -> Result<Vec<ThingDelta>, AlgebraError> {
        let documents =
            parse_bridge_devices(payload, self.max_devices, self.max_exposes_per_device)?;

        let mut devices: BTreeMap<String, ZigbeeDevice> = BTreeMap::new();
        for document in documents {
            let previous = next.devices.get(&document.friendly_name);
            let fields = previous
                .map(|device| device.fields.clone())
                .unwrap_or_default();
            let available = document
                .available
                .or_else(|| previous.and_then(|device| device.available));
            let mut capabilities = capabilities_from_exposes(&document.exposes);
            capabilities.extend(capabilities_from_fields(&fields));
            normalize_capabilities(&mut capabilities);
            devices.insert(
                document.friendly_name.clone(),
                ZigbeeDevice {
                    friendly_name: document.friendly_name,
                    slug: String::new(),
                    ieee: document.ieee,
                    model: document.model,
                    vendor: document.vendor,
                    capabilities,
                    available,
                    fields,
                },
            );
        }

        let mut deltas = Vec::new();
        let gone: Vec<String> = next
            .devices
            .keys()
            .filter(|name| !devices.contains_key(*name))
            .cloned()
            .collect();
        for name in &gone {
            if let Some(device) = next.devices.get(name) {
                deltas.extend(remove_deltas(device));
            }
        }

        let slugs = assign_slugs(devices.keys(), &next.slugs);
        for (slug, name) in &slugs {
            if let Some(device) = devices.get_mut(name) {
                device.slug = slug.clone();
            }
        }

        next.slugs = slugs;
        next.devices = devices;
        for device in next.devices.values() {
            deltas.extend(device_upserts(device, next.bridge_online));
        }
        Ok(deltas)
    }

    /// Merges state fields into one device, creating a stub device when it is unknown.
    fn apply_fields(
        &self,
        next: &mut ZigbeeState,
        friendly_name: &str,
        fields: BTreeMap<String, Value>,
    ) -> Vec<ThingDelta> {
        if !is_safe_topic_segment(friendly_name) {
            return Vec::new();
        }
        let known = next.devices.contains_key(friendly_name);
        if !known && next.devices.len() >= self.max_devices {
            return Vec::new();
        }

        let mut device = next
            .devices
            .get(friendly_name)
            .cloned()
            .unwrap_or_else(|| ZigbeeDevice {
                friendly_name: friendly_name.to_string(),
                ..ZigbeeDevice::default()
            });

        // A new representation supersedes stale channels from the previous mode.
        if fields.contains_key("color") {
            for name in ["hue", "saturation", "color_x", "color_y"] {
                device.fields.remove(name);
            }
        } else if fields.contains_key("hue") || fields.contains_key("saturation") {
            for name in ["color", "color_x", "color_y"] {
                device.fields.remove(name);
            }
        } else if fields.contains_key("color_x") || fields.contains_key("color_y") {
            for name in ["color", "hue", "saturation"] {
                device.fields.remove(name);
            }
        }
        for (name, value) in fields {
            if device.fields.len() >= MAX_STATE_FIELDS && !device.fields.contains_key(&name) {
                continue;
            }
            device.fields.insert(name, value);
        }

        device
            .capabilities
            .extend(capabilities_from_fields(&device.fields));
        normalize_capabilities(&mut device.capabilities);

        if device.slug.is_empty() {
            let mut names: BTreeSet<String> = next.devices.keys().cloned().collect();
            names.insert(friendly_name.to_string());
            let assigned = assign_slugs(names.iter(), &next.slugs);
            for (slug, name) in &assigned {
                if let Some(existing) = next.devices.get_mut(name) {
                    existing.slug = slug.clone();
                }
            }
            device.slug = assigned
                .iter()
                .find(|(_, name)| name.as_str() == friendly_name)
                .map(|(slug, _)| slug.clone())
                .unwrap_or_else(|| slugify(friendly_name));
            next.slugs = assigned;
        }

        let mut deltas = device_upserts(&device, next.bridge_online);
        deltas.extend(device_events(&device));
        // A later battery report must never replay a previous press.
        device.fields.remove("action");
        next.devices.insert(friendly_name.to_string(), device);
        deltas
    }

    /// Encodes one bus command into the publish frame that performs it.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnknownThing`] when the key is not a `<slug>/<capability>` key this
    /// codec owns, [`AlgebraError::UnsupportedCommand`] when the capability cannot be
    /// actuated, when the request schema is not the one the thing speaks, or when the
    /// payload cannot be expressed, and [`AlgebraError::Encode`] when the payload cannot be
    /// serialized or the device's friendly name is not a safe topic segment.
    pub fn encode_command(
        &self,
        state: &ZigbeeState,
        key: &ThingKey,
        command: ZigbeeCommand,
    ) -> Result<ZigbeeFrame, AlgebraError> {
        let (slug, capability) = parse_capability_key(key)
            .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;
        let device = state
            .device_by_slug(&slug)
            .filter(|device| device.capabilities.contains(&capability))
            .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;

        if !capability.is_commandable() {
            return Err(unsupported(format!(
                "capability '{}' is a reading and cannot be commanded",
                capability.key_segment()
            )));
        }
        if command.schema.as_str() != capability.schema_tag() {
            return Err(unsupported(format!(
                "thing '{key}' speaks '{}', not '{}'",
                capability.schema_tag(),
                command.schema.as_str()
            )));
        }
        if !is_safe_topic_segment(&device.friendly_name) {
            return Err(AlgebraError::Encode {
                message: "device friendly name is not a safe topic segment".to_string(),
            });
        }

        let payload = encode_capability_command(capability, &command.payload)?;
        let body = serde_json::to_vec(&payload).map_err(|err| AlgebraError::Encode {
            message: err.to_string(),
        })?;
        Ok(ZigbeeFrame {
            topic: self.set_topic(&device.friendly_name),
            payload: body,
            retained: false,
        })
    }
}

impl StreamAdapter for ZigbeeCodec {
    type State = ZigbeeState;
    type Frame = ZigbeeFrame;
    type Command = ZigbeeCommand;

    fn decode_frame(
        &self,
        state: &Self::State,
        frame: Self::Frame,
    ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
        ZigbeeCodec::decode_frame(self, state, frame)
    }

    fn encode_command(
        &self,
        state: &Self::State,
        key: &ThingKey,
        cmd: Self::Command,
    ) -> Result<Self::Frame, AlgebraError> {
        ZigbeeCodec::encode_command(self, state, key, cmd)
    }
}

/// Whether `segment` is safe to use as one MQTT topic segment.
///
/// Empty segments, wildcards, path separators and control characters are rejected, as is
/// anything longer than [`MAX_TOPIC_PREFIX_BYTES`] plus the friendly-name allowance.
#[must_use]
pub fn is_safe_topic_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_TOPIC_BYTES
        && !segment.contains('/')
        && !segment.contains('+')
        && !segment.contains('#')
        && !segment.chars().any(char::is_control)
}

/// Reduces a bridge-supplied name to a safe key segment.
///
/// ASCII alphanumerics are lower-cased, every other character becomes a single `-`, runs of
/// separators collapse, the result is trimmed and truncated to [`MAX_SLUG_BYTES`], and an
/// empty result becomes `device`. The output can only contain characters a [`ThingKey`]
/// segment accepts, so it can never be `.`, `..` or a path.
#[must_use]
pub fn slugify(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SLUG_BYTES));
    let mut pending_separator = false;
    for ch in raw.chars() {
        if out.len() >= MAX_SLUG_BYTES {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            if pending_separator && !out.is_empty() {
                out.push('-');
            }
            pending_separator = false;
            out.push(ch.to_ascii_lowercase());
        } else {
            pending_separator = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "device".to_string()
    } else {
        out
    }
}

/// Assigns a slug to every name, keeping the slug a name already had.
///
/// Names are visited in sorted order, so the assignment is a function of the name set and the
/// previous assignment — never of arrival order. A collision appends `-2`, `-3`, ... until the
/// slug is free. The returned map is `slug -> friendly name`, which is what
/// [`ZigbeeState::device_by_slug`] needs; `previous` uses the same direction.
fn assign_slugs<'a>(
    names: impl Iterator<Item = &'a String>,
    previous: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut by_name: BTreeMap<&str, &str> = BTreeMap::new();
    for (slug, name) in previous {
        by_name.insert(name.as_str(), slug.as_str());
    }

    let mut ordered: Vec<&String> = names.collect();
    ordered.sort_unstable();

    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut taken: BTreeSet<String> = BTreeSet::new();
    for name in ordered {
        let kept = by_name
            .get(name.as_str())
            .map(|slug| (*slug).to_string())
            .filter(|slug| !taken.contains(slug));
        let slug = match kept {
            Some(slug) => slug,
            None => {
                let base = slugify(name);
                if !taken.contains(&base) {
                    base
                } else {
                    let mut suffix = 2u32;
                    loop {
                        let candidate = format!("{base}-{suffix}");
                        if !taken.contains(&candidate) {
                            break candidate;
                        }
                        suffix += 1;
                    }
                }
            }
        };
        taken.insert(slug.clone());
        out.insert(slug, name.clone());
    }
    out
}

/// The key of one capability thing.
pub fn capability_key(slug: &str, capability: ZigbeeCapability) -> Result<ThingKey, AlgebraError> {
    ThingKey::new(format!("{slug}/{}", capability.key_segment()))
}

/// The key of one device's availability thing.
pub fn availability_key(slug: &str) -> Result<ThingKey, AlgebraError> {
    ThingKey::new(format!("{slug}/availability"))
}

/// Splits a `<slug>/<capability>` key.
#[must_use]
pub fn parse_capability_key(key: &ThingKey) -> Option<(String, ZigbeeCapability)> {
    let segments = key.segments();
    if segments.len() != 2 {
        return None;
    }
    let capability = ZigbeeCapability::from_key_segment(segments[1])?;
    Some((segments[0].to_string(), capability))
}

/// Splits a `<slug>/availability` key.
#[must_use]
pub fn parse_availability_key(key: &ThingKey) -> Option<String> {
    let segments = key.segments();
    if segments.len() != 2 || segments[1] != "availability" {
        return None;
    }
    Some(segments[0].to_string())
}

/// Classifies one topic against `prefix`.
#[must_use]
pub fn classify_topic(prefix: &str, topic: &str) -> InboundTopic {
    let prefix = prefix.trim_matches('/');
    let Some(rest) = topic
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return InboundTopic::Ignored;
    };
    if rest.is_empty() {
        return InboundTopic::Ignored;
    }
    let segments: Vec<&str> = rest.split('/').collect();
    if segments
        .iter()
        .any(|segment| segment.is_empty() || segment.contains('+') || segment.contains('#'))
    {
        return InboundTopic::Ignored;
    }

    if segments[0] == "bridge" {
        return match segments.as_slice() {
            ["bridge", "state"] => InboundTopic::BridgeState,
            ["bridge", "devices"] => InboundTopic::BridgeDevices,
            _ => InboundTopic::Ignored,
        };
    }
    if segments[0] == "zcl" {
        if let ["zcl", cluster, device] = segments.as_slice() {
            if let Some(cluster) = parse_cluster_id(cluster) {
                return InboundTopic::NativeZcl {
                    cluster,
                    device: (*device).to_string(),
                };
            }
        }
        return InboundTopic::Ignored;
    }
    match segments.as_slice() {
        [friendly_name] => InboundTopic::DeviceState {
            friendly_name: (*friendly_name).to_string(),
        },
        [friendly_name, "availability"] => InboundTopic::DeviceAvailability {
            friendly_name: (*friendly_name).to_string(),
        },
        _ => InboundTopic::Ignored,
    }
}

/// Parses a four-hex-digit cluster identifier from a topic segment.
fn parse_cluster_id(raw: &str) -> Option<u16> {
    if raw.len() != 4 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(raw, 16).ok()
}

/// Parses an availability payload, which is either `{"state": "online"}` or the bare word.
fn parse_availability_payload(payload: &[u8]) -> Result<bool, AlgebraError> {
    let text = std::str::from_utf8(payload)
        .map_err(|err| decode_error(format!("availability payload is not utf-8: {err}")))?
        .trim();
    let word = match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => map
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        Ok(Value::String(word)) => word,
        Ok(_) => String::new(),
        Err(_) => text.to_string(),
    };
    match word.trim().to_ascii_lowercase().as_str() {
        "online" => Ok(true),
        "offline" => Ok(false),
        other => Err(decode_error(format!(
            "availability word '{other}' is neither online nor offline"
        ))),
    }
}

/// Parses one device state document into bounded fields.
fn parse_state_payload(payload: &[u8]) -> Result<BTreeMap<String, Value>, AlgebraError> {
    let value: Value = serde_json::from_slice(payload)
        .map_err(|err| decode_error(format!("device state is not json: {err}")))?;
    let Value::Object(map) = value else {
        return Err(decode_error("device state must be a json object"));
    };
    Ok(bounded_fields(map))
}

/// Keeps only bounded, well-formed field names, in a deterministic order.
fn bounded_fields(map: Map<String, Value>) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for (name, value) in map {
        if out.len() >= MAX_STATE_FIELDS {
            break;
        }
        if name.is_empty()
            || name.len() > MAX_FIELD_NAME_BYTES
            || name.chars().any(char::is_control)
        {
            continue;
        }
        out.insert(name, value);
    }
    out
}

/// Parses one `bridge/devices` document into bounded, deduplicated, sorted devices.
fn parse_bridge_devices(
    payload: &[u8],
    max_devices: usize,
    max_exposes_per_device: usize,
) -> Result<Vec<BridgeDevice>, AlgebraError> {
    let value: Value = serde_json::from_slice(payload)
        .map_err(|err| decode_error(format!("bridge inventory is not json: {err}")))?;
    let Value::Array(entries) = value else {
        return Err(decode_error("bridge inventory must be a json array"));
    };

    let mut out: BTreeMap<String, BridgeDevice> = BTreeMap::new();
    for entry in entries {
        let Some(device) = parse_bridge_device(&entry, max_exposes_per_device) else {
            continue;
        };
        if out.len() >= max_devices && !out.contains_key(&device.friendly_name) {
            continue;
        }
        out.entry(device.friendly_name.clone()).or_insert(device);
    }
    Ok(out.into_values().collect())
}

/// Parses one inventory entry, or `None` when it carries no usable friendly name.
fn parse_bridge_device(entry: &Value, max_exposes: usize) -> Option<BridgeDevice> {
    let map = entry.as_object()?;
    let friendly_name = map.get("friendly_name").and_then(Value::as_str)?;
    if !is_safe_topic_segment(friendly_name) || friendly_name.len() > MAX_FRIENDLY_NAME_BYTES {
        return None;
    }

    let definition = map.get("definition").and_then(Value::as_object);
    let exposes_value = definition
        .and_then(|definition| definition.get("exposes"))
        .or_else(|| map.get("exposes"));
    let mut budget = max_exposes;
    let mut exposes = Vec::new();
    if let Some(Value::Array(items)) = exposes_value {
        for item in items {
            if budget == 0 {
                break;
            }
            if let Some(expose) = parse_expose(item, 1, &mut budget) {
                exposes.push(expose);
            }
        }
    }

    Some(BridgeDevice {
        friendly_name: friendly_name.to_string(),
        ieee: bounded_text(map.get("ieee_address"), MAX_FIELD_NAME_BYTES),
        model: definition
            .and_then(|definition| bounded_text(definition.get("model"), MAX_FIELD_NAME_BYTES)),
        vendor: definition
            .and_then(|definition| bounded_text(definition.get("vendor"), MAX_FIELD_NAME_BYTES)),
        available: map.get("available").and_then(Value::as_bool),
        exposes,
    })
}

/// Reads a bounded, control-character-free string field.
fn bounded_text(value: Option<&Value>, limit: usize) -> Option<String> {
    let text = value?.as_str()?;
    if text.is_empty() || text.len() > limit || text.chars().any(char::is_control) {
        return None;
    }
    Some(text.to_string())
}

/// Parses one expose, spending one unit of `budget` and stopping at [`MAX_EXPOSE_DEPTH`].
fn parse_expose(value: &Value, depth: usize, budget: &mut usize) -> Option<ZigbeeExpose> {
    if depth > MAX_EXPOSE_DEPTH || *budget == 0 {
        return None;
    }
    let map = value.as_object()?;
    *budget -= 1;

    let kind = map
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_ascii_lowercase();
    let name = map
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let property = map
        .get("property")
        .and_then(Value::as_str)
        .unwrap_or(name.as_str())
        .to_string();
    let access = map
        .get("access")
        .and_then(Value::as_u64)
        .map(|access| u8::try_from(access.min(255)).unwrap_or(255))
        .unwrap_or(0);

    let mut features = Vec::new();
    if let Some(Value::Array(items)) = map.get("features") {
        for item in items {
            if *budget == 0 {
                break;
            }
            if let Some(feature) = parse_expose(item, depth + 1, budget) {
                features.push(feature);
            }
        }
    }

    Some(ZigbeeExpose {
        kind: bounded_word(&kind, MAX_FIELD_NAME_BYTES),
        name: bounded_word(&name, MAX_FIELD_NAME_BYTES),
        property: bounded_word(&property, MAX_FIELD_NAME_BYTES),
        access,
        features,
    })
}

/// Trims a word to `limit` bytes and drops it when it is empty or carries control bytes.
fn bounded_word(raw: &str, limit: usize) -> String {
    let trimmed: String = raw
        .chars()
        .filter(|ch| !ch.is_control())
        .take(limit)
        .collect();
    trimmed
}

/// The capability a bridge property name implies.
#[must_use]
pub fn capability_for_property(property: &str) -> Option<ZigbeeCapability> {
    match property.trim().to_ascii_lowercase().as_str() {
        "state" => Some(ZigbeeCapability::Switch),
        "brightness" => Some(ZigbeeCapability::Brightness),
        "hue" | "saturation" | "color" | "color_xy" | "color_hs" | "color_rgb" => {
            Some(ZigbeeCapability::Color)
        }
        "color_temp" | "color_temperature" => Some(ZigbeeCapability::ColorTemp),
        "power" => Some(ZigbeeCapability::Power),
        "energy" => Some(ZigbeeCapability::Energy),
        "lock_state" | "lock" => Some(ZigbeeCapability::Lock),
        "position" => Some(ZigbeeCapability::Cover),
        "tilt" => Some(ZigbeeCapability::Blind),
        "current_heating_setpoint"
        | "occupied_heating_setpoint"
        | "local_temperature"
        | "system_mode"
        | "running_state"
        | "pi_heating_demand" => Some(ZigbeeCapability::Thermostat),
        "contact" => Some(ZigbeeCapability::Contact),
        "occupancy" => Some(ZigbeeCapability::Occupancy),
        "motion" | "presence" | "pir" => Some(ZigbeeCapability::Motion),
        "temperature" => Some(ZigbeeCapability::Temperature),
        "humidity" => Some(ZigbeeCapability::Humidity),
        "illuminance" | "illuminance_lux" => Some(ZigbeeCapability::Illuminance),
        "water_leak" | "leak" => Some(ZigbeeCapability::Leak),
        "smoke" => Some(ZigbeeCapability::Smoke),
        "carbon_monoxide" | "co" => Some(ZigbeeCapability::Co),
        "battery" => Some(ZigbeeCapability::Battery),
        "action" => Some(ZigbeeCapability::Button),
        _ => None,
    }
}

/// The capabilities one expose implies, including its nested features.
#[must_use]
pub fn capabilities_from_expose(expose: &ZigbeeExpose) -> BTreeSet<ZigbeeCapability> {
    let mut out = BTreeSet::new();
    collect_expose(expose, &mut out);
    out
}

fn collect_expose(expose: &ZigbeeExpose, out: &mut BTreeSet<ZigbeeCapability>) {
    if let Some(capability) = capability_for_property(&expose.property) {
        out.insert(capability);
    }
    // A typed expose still names a capability when its property does not: a `cover` expose
    // with only a `tilt` feature, for example.
    match expose.kind.as_str() {
        "cover" => {
            out.insert(ZigbeeCapability::Cover);
        }
        "lock" => {
            out.insert(ZigbeeCapability::Lock);
        }
        "climate" => {
            out.insert(ZigbeeCapability::Thermostat);
        }
        _ => {}
    }
    for feature in &expose.features {
        collect_expose(feature, out);
    }
}

/// The capabilities a whole expose list implies.
#[must_use]
pub fn capabilities_from_exposes(exposes: &[ZigbeeExpose]) -> BTreeSet<ZigbeeCapability> {
    let mut out = BTreeSet::new();
    for expose in exposes {
        collect_expose(expose, &mut out);
    }
    out
}

/// The capabilities observed state fields imply.
#[must_use]
pub fn capabilities_from_fields(fields: &BTreeMap<String, Value>) -> BTreeSet<ZigbeeCapability> {
    let mut out = BTreeSet::new();
    for name in fields.keys() {
        if let Some(capability) = capability_for_property(name) {
            out.insert(capability);
        }
    }
    if fields.contains_key("color_x") && fields.contains_key("color_y") {
        out.insert(ZigbeeCapability::Color);
    }
    out
}

/// Reconciles a capability set so one device cannot expose a contradictory surface.
///
/// Two rules, both about not letting a Standard actuator appear next to a barrier:
///
/// - a metered switch also projects `outlet@1`, so a plug reports both;
/// - a device that declares `lock@1`, `cover@1` or `blind@1` never keeps `switch@1`, even
///   though a bridge publishes a lock's bolt and a cover's word under the same `state`
///   property. Without this rule a lock could be actuated through a Standard schema.
fn normalize_capabilities(capabilities: &mut BTreeSet<ZigbeeCapability>) {
    let metered = capabilities.contains(&ZigbeeCapability::Power)
        || capabilities.contains(&ZigbeeCapability::Energy);
    if metered && capabilities.contains(&ZigbeeCapability::Switch) {
        capabilities.insert(ZigbeeCapability::Outlet);
    }
    let barrier = capabilities.contains(&ZigbeeCapability::Lock)
        || capabilities.contains(&ZigbeeCapability::Cover)
        || capabilities.contains(&ZigbeeCapability::Blind);
    if barrier {
        capabilities.remove(&ZigbeeCapability::Switch);
    }
}

/// The IAS zone kind a device's alarm capability implies.
///
/// A device that declares several alarm capabilities resolves to the first in
/// [`IasZoneKind::ALL`], so the mapping is total and deterministic; a device that declares
/// none yields `None` and a zone notification contributes no field.
#[must_use]
pub fn ias_zone_kind_for(device: &ZigbeeDevice) -> Option<IasZoneKind> {
    let pairs = [
        (ZigbeeCapability::Contact, IasZoneKind::Contact),
        (ZigbeeCapability::Motion, IasZoneKind::Motion),
        (ZigbeeCapability::Leak, IasZoneKind::Leak),
        (ZigbeeCapability::Smoke, IasZoneKind::Smoke),
        (ZigbeeCapability::Co, IasZoneKind::Co),
    ];
    for kind in IasZoneKind::ALL {
        let capability = pairs
            .iter()
            .find(|(_, candidate)| *candidate == kind)
            .map(|(capability, _)| *capability);
        if let Some(capability) = capability {
            if device.capabilities.contains(&capability) {
                return Some(kind);
            }
        }
    }
    None
}

/// Every upsert one device implies right now.
fn device_upserts(device: &ZigbeeDevice, bridge_online: Option<bool>) -> Vec<ThingDelta> {
    let mut out = Vec::with_capacity(device.capabilities.len() + 1);
    if let Ok(key) = availability_key(&device.slug) {
        out.push(ThingDelta::Upsert {
            key,
            schemas: vec![tag(AVAILABILITY_SCHEMA_TAG)],
            state: json!({
                "status": if device.is_available(bridge_online) { "up" } else { "down" }
            }),
        });
    }
    for capability in &device.capabilities {
        let Some(state) = capability_state(*capability, &device.fields) else {
            continue;
        };
        let Ok(key) = capability_key(&device.slug, *capability) else {
            continue;
        };
        out.push(ThingDelta::Upsert {
            key,
            schemas: vec![tag(capability.schema_tag())],
            state,
        });
    }
    out
}

/// Every event one device implies right now.
///
/// Only a stateless button produces an event: a press is not durable state, so it is emitted
/// rather than upserted.
fn device_events(device: &ZigbeeDevice) -> Vec<ThingDelta> {
    let Some(action) = button_action(&device.fields) else {
        return Vec::new();
    };
    let Ok(key) = capability_key(&device.slug, ZigbeeCapability::Button) else {
        return Vec::new();
    };
    let (action, button) = shared_button_words(&action);
    let mut payload = Map::new();
    payload.insert("action".to_string(), json!(action));
    if let Some(button) = button {
        payload.insert("button".to_string(), json!(button));
    }
    vec![ThingDelta::Emit {
        key,
        schema: tag(BUTTON_SCHEMA_TAG),
        payload: Value::Object(payload),
    }]
}

/// Every removal one device implies.
fn remove_deltas(device: &ZigbeeDevice) -> Vec<ThingDelta> {
    device
        .keys()
        .into_iter()
        .map(|key| ThingDelta::Remove { key })
        .collect()
}

/// A validated schema tag from a static literal.
fn tag(raw: &'static str) -> SchemaTag {
    SchemaTag::new(raw).expect("static zigbee schema tag is valid")
}

/// The state payload one capability implies, or `None` when the device has not reported it.
#[must_use]
pub fn capability_state(
    capability: ZigbeeCapability,
    fields: &BTreeMap<String, Value>,
) -> Option<Value> {
    match capability {
        ZigbeeCapability::Switch => switch_state(fields).map(|on| json!({ "on": on })),
        ZigbeeCapability::Outlet => {
            let on = switch_state(fields)?;
            let in_use = field_f64(fields, "power").map_or(on, |watts| watts > 0.0);
            Some(json!({ "on": on, "in_use": in_use }))
        }
        ZigbeeCapability::Brightness => {
            let raw = field_f64(fields, "brightness")?;
            let level = (raw / MAX_BRIGHTNESS_RAW).clamp(0.0, 1.0);
            Some(json!({ "level": round3(level) }))
        }
        ZigbeeCapability::Color => color_state(fields),
        ZigbeeCapability::ColorTemp => {
            let mireds = field_f64(fields, "color_temp")?;
            if !(MIN_MIREDS..=MAX_MIREDS).contains(&mireds) {
                return None;
            }
            let mireds = mireds.round();
            let kelvin = (1_000_000.0 / mireds).round();
            Some(json!({ "kelvin": kelvin as u32, "mireds": mireds as u32 }))
        }
        ZigbeeCapability::Power => {
            let watts = field_f64(fields, "power")?;
            Some(json!({ "watts": watts }))
        }
        ZigbeeCapability::Energy => {
            let kwh = field_f64(fields, "energy")?;
            if kwh < 0.0 {
                return None;
            }
            Some(json!({ "kwh": kwh, "cumulative": true }))
        }
        ZigbeeCapability::Lock => lock_state(fields),
        ZigbeeCapability::Cover | ZigbeeCapability::Blind => cover_state(fields),
        ZigbeeCapability::Thermostat => thermostat_state(fields),
        ZigbeeCapability::Contact => {
            let contact = field_bool(fields, "contact")?;
            Some(json!({ "open": !contact }))
        }
        ZigbeeCapability::Motion => {
            let detected = first_bool(fields, &["motion", "presence", "pir"])?;
            Some(json!({ "detected": detected }))
        }
        ZigbeeCapability::Occupancy => {
            let occupied = field_bool(fields, "occupancy")?;
            Some(json!({ "occupied": occupied }))
        }
        ZigbeeCapability::Temperature => {
            let celsius = field_f64(fields, "temperature")?;
            Some(json!({ "celsius": celsius }))
        }
        ZigbeeCapability::Humidity => {
            let percent = field_f64(fields, "humidity")?.clamp(0.0, 100.0);
            Some(json!({ "percent": percent }))
        }
        ZigbeeCapability::Illuminance => {
            let lux = field_f64(fields, "illuminance_lux")
                .or_else(|| field_f64(fields, "illuminance"))?;
            if lux < 0.0 {
                return None;
            }
            Some(json!({ "lux": lux }))
        }
        ZigbeeCapability::Leak => {
            let detected = first_bool(fields, &["water_leak", "leak"])?;
            Some(json!({ "detected": detected }))
        }
        ZigbeeCapability::Smoke => {
            let detected = field_bool(fields, "smoke")?;
            Some(json!({ "detected": detected }))
        }
        ZigbeeCapability::Co => {
            let detected = first_bool(fields, &["carbon_monoxide", "co"])?;
            Some(json!({ "detected": detected }))
        }
        ZigbeeCapability::Battery => {
            let level = field_f64(fields, "battery")?.clamp(0.0, 100.0);
            let low = field_bool(fields, "battery_low").unwrap_or(level <= LOW_BATTERY_PERCENT);
            Some(json!({ "level": level, "low": low }))
        }
        // A button press is an event, never durable state.
        ZigbeeCapability::Button => None,
    }
}

/// Reads a switch-style `on` value from a device's `state` field.
fn switch_state(fields: &BTreeMap<String, Value>) -> Option<bool> {
    let value = fields.get("state")?;
    match value {
        Value::Bool(on) => Some(*on),
        Value::Number(number) => number.as_f64().map(|raw| raw != 0.0),
        Value::String(word) => match word.trim().to_ascii_lowercase().as_str() {
            "on" | "true" | "1" => Some(true),
            "off" | "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Builds a `color@1` payload from whichever colour representation the device reported.
fn color_state(fields: &BTreeMap<String, Value>) -> Option<Value> {
    if let Some(map) = fields.get("color").and_then(Value::as_object) {
        let hue = map.get("hue").and_then(Value::as_f64);
        let saturation = map.get("saturation").and_then(Value::as_f64);
        if hue.is_some() || saturation.is_some() {
            let mut out = Map::new();
            if let Some(hue) = hue {
                out.insert("hue".to_string(), json!(round1(hue.clamp(0.0, 360.0))));
            }
            if let Some(saturation) = saturation {
                // The bridge counts saturation in percent; `color@1` counts 0.0 to 1.0.
                out.insert(
                    "saturation".to_string(),
                    json!(round3(saturation.clamp(0.0, 100.0) / 100.0)),
                );
            }
            return Some(Value::Object(out));
        }
        if let (Some(x), Some(y)) = (
            map.get("x").and_then(Value::as_f64),
            map.get("y").and_then(Value::as_f64),
        ) {
            return Some(hue_saturation_payload(xy_to_hue_saturation(x, y)));
        }
    }
    let direct: Map<_, _> = ["hue", "saturation"]
        .into_iter()
        .filter_map(|key| field_f64(fields, key).map(|v| (key.to_owned(), json!(v))))
        .collect();
    if !direct.is_empty() {
        return Some(Value::Object(direct));
    }
    let x = field_f64(fields, "color_x")?;
    let y = field_f64(fields, "color_y")?;
    Some(hue_saturation_payload(xy_to_hue_saturation(x, y)))
}

/// The `color@1` payload of a hue and a saturation percent.
fn hue_saturation_payload((hue, saturation_percent): (f64, f64)) -> Value {
    json!({ "hue": hue, "saturation": round3(saturation_percent / 100.0) })
}

/// Converts CIE 1931 chromaticity coordinates into hue degrees and saturation percent.
///
/// The conversion assumes luminance `Y = 1`, maps `XYZ` onto linear sRGB primaries, clamps
/// negative components to zero and reads hue and saturation from the resulting HSV triple. It
/// is an approximation of a device's colour, not a colourimetric guarantee, which is why the
/// result is rounded to one decimal.
#[must_use]
pub fn xy_to_hue_saturation(x: f64, y: f64) -> (f64, f64) {
    if !x.is_finite() || !y.is_finite() || y <= 0.0 {
        return (0.0, 0.0);
    }
    let big_x = x / y;
    let big_z = (1.0 - x - y) / y;
    let red = (3.2406 * big_x - 1.5372 - 0.4986 * big_z).max(0.0);
    let green = (-0.9689 * big_x + 1.8758 + 0.0415 * big_z).max(0.0);
    let blue = (0.0557 * big_x - 0.2040 + 1.0570 * big_z).max(0.0);

    let max = red.max(green).max(blue);
    let min = red.min(green).min(blue);
    if max <= 0.0 {
        return (0.0, 0.0);
    }
    let delta = max - min;
    let saturation = delta / max;
    let hue = if delta == 0.0 {
        0.0
    } else if (max - red).abs() < f64::EPSILON {
        60.0 * (((green - blue) / delta) % 6.0)
    } else if (max - green).abs() < f64::EPSILON {
        60.0 * (((blue - red) / delta) + 2.0)
    } else {
        60.0 * (((red - green) / delta) + 4.0)
    };
    let hue = if hue < 0.0 { hue + 360.0 } else { hue };
    (
        round1(hue.clamp(0.0, 360.0)),
        round1((saturation * 100.0).clamp(0.0, 100.0)),
    )
}

/// Builds a `lock@1` payload, refusing a bolt position this adapter cannot classify.
fn lock_state(fields: &BTreeMap<String, Value>) -> Option<Value> {
    let word = field_str(fields, "lock_state").or_else(|| field_str(fields, "state"))?;
    let normalized = match word.trim().to_ascii_lowercase().as_str() {
        "locked" | "lock" | "secured" => "locked",
        "unlocked" | "unlock" | "unsecured" => "unlocked",
        "jammed" => "jammed",
        "not_fully_locked" | "not fully locked" => "not_fully_locked",
        // An unrecognised word is never reported as unlocked.
        _ => return None,
    };
    Some(json!({ "locked": normalized == "locked", "state": normalized }))
}

/// Builds a `cover@1` or `blind@1` payload.
///
/// A position is never guessed: it is only published when the device reported one within
/// `0..=100`, and a device that reports neither a position nor a state word publishes
/// nothing at all.
fn cover_state(fields: &BTreeMap<String, Value>) -> Option<Value> {
    let position = field_f64(fields, "position")
        .filter(|position| (0.0..=100.0).contains(position))
        .map(|position| json!(round3(position / 100.0)));
    let tilt = field_f64(fields, "tilt")
        .filter(|tilt| (0.0..=100.0).contains(tilt))
        .map(|tilt| json!(round3(tilt / 100.0)));
    let word = field_str(fields, "state").and_then(cover_word);

    if position.is_none() && tilt.is_none() && word.is_none() {
        return None;
    }
    let mut out = Map::new();
    if let Some(position) = position {
        out.insert("position".to_string(), position);
    }
    if let Some(tilt) = tilt {
        out.insert("tilt".to_string(), tilt);
    }
    if let Some(word) = word {
        out.insert("state".to_string(), json!(word));
    }
    Some(Value::Object(out))
}

/// Normalizes a cover state word, dropping anything unrecognised.
fn cover_word(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "open" => Some("open"),
        "closed" | "close" => Some("closed"),
        "opening" => Some("opening"),
        "closing" => Some("closing"),
        "stopped" | "stop" => Some("stopped"),
        _ => None,
    }
}

/// Builds a `thermostat@1` payload from whichever fields the device reported.
fn thermostat_state(fields: &BTreeMap<String, Value>) -> Option<Value> {
    let mut out = Map::new();
    if let Some(current) = field_f64(fields, "local_temperature") {
        out.insert("current_celsius".to_string(), json!(current));
    }
    if let Some(target) = field_f64(fields, "current_heating_setpoint")
        .or_else(|| field_f64(fields, "occupied_heating_setpoint"))
    {
        out.insert("target_celsius".to_string(), json!(target));
    }
    if let Some(mode) = field_str(fields, "system_mode").and_then(thermostat_mode) {
        out.insert("mode".to_string(), json!(mode));
    }
    if let Some(action) = field_str(fields, "running_state").and_then(thermostat_action) {
        out.insert("hvac_action".to_string(), json!(action));
    }
    if out.is_empty() {
        return None;
    }
    Some(Value::Object(out))
}

/// Normalizes a thermostat mode word, dropping anything unrecognised.
fn thermostat_mode(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" => Some("off"),
        "heat" | "heating" => Some("heat"),
        "cool" | "cooling" => Some("cool"),
        "auto" => Some("auto"),
        "dry" => Some("dry"),
        "fan_only" | "fan only" => Some("fan_only"),
        _ => None,
    }
}

/// Normalizes a thermostat running-state word, dropping anything unrecognised.
fn thermostat_action(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "idle" => Some("idle"),
        "heat" | "heating" => Some("heating"),
        "cool" | "cooling" => Some("cooling"),
        "fan" | "fan_only" => Some("fan"),
        _ => None,
    }
}

/// The bounded action word of a stateless button press.
fn button_action(fields: &BTreeMap<String, Value>) -> Option<String> {
    let word = field_str(fields, "action")?.trim();
    // Dropping punctuation or truncating could turn an unrelated word into a press.
    (!word.is_empty()
        && word.len() <= MAX_ACTION_BYTES
        && word.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
        .then(|| word.to_ascii_lowercase())
}

/// The shared `button@1` words for a bridge action word, and the button it names.
///
/// Zigbee2MQTT names presses `single`, `double`, `triple`, `long`, `hold` and `release`,
/// sometimes with the button's number (`1_single`, `button_2_double`, `single_3`). Those
/// become the shared words with a `button`; any other word (`brightness_up`) is the remote's
/// own and is kept as it is.
fn shared_button_words(word: &str) -> (String, Option<u32>) {
    let shared = |kind: &str| match kind {
        "single" | "press" | "single_press" => Some("press"),
        "double" | "double_press" => Some("double_press"),
        "triple" | "triple_press" => Some("triple_press"),
        "long" | "long_press" => Some("long_press"),
        "hold" => Some("hold_press"),
        "release" => Some("hold_release"),
        _ => None,
    };
    if let Some(action) = shared(word) {
        return (action.to_string(), None);
    }
    let tokens: Vec<&str> = word.split('_').collect();
    let numbers: Vec<(usize, u32)> = tokens
        .iter()
        .enumerate()
        .filter_map(|(at, token)| token.parse::<u32>().ok().map(|n| (at, n)))
        .collect();
    if let [(at, number)] = numbers[..] {
        let rest: Vec<&str> = tokens
            .iter()
            .enumerate()
            .filter(|(i, token)| *i != at && **token != "button")
            .map(|(_, token)| *token)
            .collect();
        if let Some(action) = shared(&rest.join("_")) {
            if (1..=255).contains(&number) {
                return (action.to_string(), Some(number));
            }
        }
    }
    (word.to_string(), None)
}

/// Reads a string field.
fn field_str<'a>(fields: &'a BTreeMap<String, Value>, name: &str) -> Option<&'a str> {
    fields.get(name).and_then(Value::as_str)
}

/// Reads a finite numeric field.
fn field_f64(fields: &BTreeMap<String, Value>, name: &str) -> Option<f64> {
    fields
        .get(name)
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite())
}

/// Reads a boolean field, accepting the words and numbers a bridge may publish.
fn field_bool(fields: &BTreeMap<String, Value>, name: &str) -> Option<bool> {
    match fields.get(name)? {
        Value::Bool(value) => Some(*value),
        Value::Number(number) => number.as_f64().map(|raw| raw != 0.0),
        Value::String(word) => match word.trim().to_ascii_lowercase().as_str() {
            "true" | "on" | "1" => Some(true),
            "false" | "off" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// The first boolean among `names`.
fn first_bool(fields: &BTreeMap<String, Value>, names: &[&str]) -> Option<bool> {
    names.iter().find_map(|name| field_bool(fields, name))
}

/// Rounds to three decimals so an unchanged reading compares equal.
fn round3(value: f64) -> f64 {
    (value * 1_000.0).round() / 1_000.0
}

/// Rounds to one decimal.
fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

/// Encodes one command payload into the bridge `/set` document.
fn encode_capability_command(
    capability: ZigbeeCapability,
    payload: &Value,
) -> Result<Value, AlgebraError> {
    match capability {
        ZigbeeCapability::Switch | ZigbeeCapability::Outlet => {
            let on = required_bool(payload, "on")?;
            Ok(json!({ "state": if on { "ON" } else { "OFF" } }))
        }
        ZigbeeCapability::Brightness => {
            let level = required_fraction(payload, "level")?;
            let raw = (level * MAX_BRIGHTNESS_RAW)
                .round()
                .clamp(0.0, MAX_BRIGHTNESS_RAW) as u32;
            if raw == 0 {
                Ok(json!({ "state": "OFF" }))
            } else {
                Ok(json!({ "brightness": raw, "state": "ON" }))
            }
        }
        ZigbeeCapability::Color => {
            let (hue, saturation) =
                wrath_adapter_sdk::parse_color_payload(payload).map_err(unsupported)?;
            let mut color = Map::new();
            if let Some(hue) = hue {
                color.insert("hue".to_string(), json!(round1(hue)));
            }
            if let Some(saturation) = saturation {
                // `color@1` counts saturation from 0.0 to 1.0; the bridge counts percent.
                color.insert("saturation".to_string(), json!(round1(saturation * 100.0)));
            }
            Ok(json!({ "color": Value::Object(color) }))
        }
        ZigbeeCapability::ColorTemp => {
            let mireds = optional_number(payload, "mireds")?;
            let kelvin = optional_number(payload, "kelvin")?;
            let mireds = match (mireds, kelvin) {
                (Some(mireds), _) => {
                    if !(MIN_MIREDS..=MAX_MIREDS).contains(&mireds) {
                        return Err(unsupported(format!(
                            "mireds must be within {MIN_MIREDS}..={MAX_MIREDS}"
                        )));
                    }
                    mireds.round()
                }
                (None, Some(kelvin)) => {
                    if !(MIN_COLOR_TEMP_KELVIN..=MAX_COLOR_TEMP_KELVIN).contains(&kelvin) {
                        return Err(unsupported(format!(
                            "kelvin must be within {MIN_COLOR_TEMP_KELVIN}..={MAX_COLOR_TEMP_KELVIN}"
                        )));
                    }
                    (1_000_000.0 / kelvin).round()
                }
                _ => {
                    return Err(unsupported(
                        "a colour temperature command requires 'mireds' or 'kelvin'",
                    ))
                }
            };
            Ok(json!({ "color_temp": mireds as u32 }))
        }
        ZigbeeCapability::Lock => {
            let locked = required_bool(payload, "locked")?;
            Ok(json!({ "state": if locked { "LOCK" } else { "UNLOCK" } }))
        }
        ZigbeeCapability::Cover | ZigbeeCapability::Blind => {
            let blind = capability == ZigbeeCapability::Blind;
            let action = payload
                .get("action")
                .and_then(Value::as_str)
                .map(str::to_string);
            // `blind@1` also names a move `target_position` or `target_tilt`.
            let position = match optional_number(payload, "position")? {
                None if blind => optional_number(payload, "target_position")?,
                found => found,
            };
            let tilt = match optional_number(payload, "tilt")? {
                None if blind => optional_number(payload, "target_tilt")?,
                found => found,
            };
            if action.is_some() && (position.is_some() || tilt.is_some()) {
                return Err(unsupported(
                    "a cover command carries either 'action' or a position/tilt, never both",
                ));
            }
            if let Some(action) = action {
                let word = match action.trim().to_ascii_lowercase().as_str() {
                    "open" => "OPEN",
                    "close" => "CLOSE",
                    "stop" => "STOP",
                    other => {
                        return Err(unsupported(format!(
                            "unsupported cover action '{other}'; expected open, close or stop"
                        )))
                    }
                };
                return Ok(json!({ "state": word }));
            }
            if position.is_none() && tilt.is_none() {
                return Err(unsupported(
                    "a cover command requires 'action' (open/close/stop), 'position' or 'tilt'",
                ));
            }
            let mut out = Map::new();
            if let Some(position) = position {
                out.insert(
                    "position".to_string(),
                    json!(percent_from_fraction("cover position", position)?),
                );
            }
            if let Some(tilt) = tilt {
                out.insert(
                    "tilt".to_string(),
                    json!(percent_from_fraction("cover tilt", tilt)?),
                );
            }
            Ok(Value::Object(out))
        }
        ZigbeeCapability::Thermostat => {
            let target = optional_number(payload, "target_celsius")?;
            let mode = payload
                .get("mode")
                .and_then(Value::as_str)
                .map(str::to_string);
            if target.is_none() && mode.is_none() {
                return Err(unsupported(
                    "a thermostat command requires 'target_celsius' and/or 'mode'",
                ));
            }
            let mut out = Map::new();
            if let Some(target) = target {
                if !target.is_finite()
                    || !(MIN_SETPOINT_CELSIUS..=MAX_SETPOINT_CELSIUS).contains(&target)
                {
                    return Err(unsupported(format!(
                        "target_celsius must be within {MIN_SETPOINT_CELSIUS}..={MAX_SETPOINT_CELSIUS}"
                    )));
                }
                out.insert("current_heating_setpoint".to_string(), json!(target));
            }
            if let Some(mode) = mode {
                let Some(word) = thermostat_mode(&mode) else {
                    return Err(unsupported(format!("unsupported thermostat mode '{mode}'")));
                };
                out.insert("system_mode".to_string(), json!(word));
            }
            Ok(Value::Object(out))
        }
        other => Err(unsupported(format!(
            "capability '{}' cannot be commanded",
            other.key_segment()
        ))),
    }
}

/// Reads a required boolean command field.
fn required_bool(payload: &Value, name: &str) -> Result<bool, AlgebraError> {
    payload
        .get(name)
        .and_then(Value::as_bool)
        .ok_or_else(|| unsupported(format!("command requires a boolean '{name}'")))
}

/// Reads a required `0.0..=1.0` command field.
fn required_fraction(payload: &Value, name: &str) -> Result<f64, AlgebraError> {
    let value = optional_number(payload, name)?
        .ok_or_else(|| unsupported(format!("command requires a numeric '{name}'")))?;
    if !(0.0..=1.0).contains(&value) {
        return Err(unsupported(format!(
            "{name} must be a finite number within 0.0..=1.0"
        )));
    }
    Ok(value)
}

/// Reads an optional finite numeric command field.
fn optional_number(payload: &Value, name: &str) -> Result<Option<f64>, AlgebraError> {
    match payload.get(name) {
        None => Ok(None),
        Some(value) => value
            .as_f64()
            .filter(|value| value.is_finite())
            .map(Some)
            .ok_or_else(|| unsupported(format!("'{name}' must be a finite number"))),
    }
}

/// Renders a normalized fraction as a whole-number percentage.
fn percent_from_fraction(what: &str, fraction: f64) -> Result<u32, AlgebraError> {
    if !fraction.is_finite() || !(0.0..=1.0).contains(&fraction) {
        return Err(unsupported(format!(
            "{what} must be a finite number within 0.0..=1.0"
        )));
    }
    Ok((fraction * 100.0).round().clamp(0.0, 100.0) as u32)
}

/// A decode failure.
fn decode_error(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Decode {
        message: message.into(),
    }
}

/// A command this adapter cannot express.
fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(topic: &str, payload: &str) -> ZigbeeFrame {
        ZigbeeFrame {
            topic: topic.to_string(),
            payload: payload.as_bytes().to_vec(),
            retained: false,
        }
    }

    fn codec() -> ZigbeeCodec {
        ZigbeeCodec::new("zigbee2mqtt")
    }

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("valid test key")
    }

    fn command(schema: &str, payload: Value) -> ZigbeeCommand {
        ZigbeeCommand {
            schema: SchemaTag::new(schema).expect("valid test tag"),
            payload,
        }
    }

    fn upsert_state(deltas: &[ThingDelta], raw_key: &str) -> Option<Value> {
        deltas.iter().find_map(|delta| match delta {
            ThingDelta::Upsert { key, state, .. } if key.as_str() == raw_key => Some(state.clone()),
            _ => None,
        })
    }

    const INVENTORY: &str = r#"[
        {
            "ieee_address": "0x00158d0000000001",
            "friendly_name": "Living Room Lamp",
            "type": "Router",
            "definition": {
                "model": "LED1545G12",
                "vendor": "IKEA",
                "exposes": [
                    {
                        "type": "light",
                        "name": "light",
                        "property": "light",
                        "features": [
                            { "type": "switch", "name": "state", "property": "state", "access": 7 },
                            { "type": "numeric", "name": "brightness", "property": "brightness", "access": 7 },
                            { "type": "numeric", "name": "color_temp", "property": "color_temp", "access": 7 }
                        ]
                    }
                ]
            }
        },
        {
            "ieee_address": "0x00158d0000000002",
            "friendly_name": "front-door",
            "definition": {
                "model": "LOCK",
                "vendor": "Acme",
                "exposes": [
                    { "type": "lock", "name": "state", "property": "state", "access": 3 },
                    { "type": "numeric", "name": "battery", "property": "battery", "access": 1 }
                ]
            }
        }
    ]"#;

    #[test]
    fn topics_are_classified_against_the_prefix() {
        assert_eq!(
            classify_topic("zigbee2mqtt", "zigbee2mqtt/bridge/state"),
            InboundTopic::BridgeState
        );
        assert_eq!(
            classify_topic("zigbee2mqtt", "zigbee2mqtt/bridge/devices"),
            InboundTopic::BridgeDevices
        );
        assert_eq!(
            classify_topic("zigbee2mqtt", "zigbee2mqtt/kitchen/availability"),
            InboundTopic::DeviceAvailability {
                friendly_name: "kitchen".to_string()
            }
        );
        assert_eq!(
            classify_topic("zigbee2mqtt", "zigbee2mqtt/kitchen"),
            InboundTopic::DeviceState {
                friendly_name: "kitchen".to_string()
            }
        );
        assert_eq!(
            classify_topic("zigbee2mqtt", "zigbee2mqtt/zcl/0006/0x00158d0000000001"),
            InboundTopic::NativeZcl {
                cluster: 0x0006,
                device: "0x00158d0000000001".to_string()
            }
        );
    }

    #[test]
    fn foreign_wildcard_and_deep_topics_are_ignored() {
        for topic in [
            "other/bridge/devices",
            "zigbee2mqtt",
            "zigbee2mqtt/",
            "zigbee2mqtt/bridge",
            "zigbee2mqtt/bridge/other",
            "zigbee2mqtt/+/availability",
            "zigbee2mqtt/kitchen/#",
            "zigbee2mqtt/kitchen/set",
            "zigbee2mqtt/kitchen/availability/extra",
            "zigbee2mqtt/zcl/0006",
            "zigbee2mqtt/zcl/zzzz/device",
            "zigbee2mqtt//state",
        ] {
            assert_eq!(
                classify_topic("zigbee2mqtt", topic),
                InboundTopic::Ignored,
                "{topic} must be ignored"
            );
        }
    }

    #[test]
    fn slugs_are_safe_key_segments() {
        assert_eq!(slugify("Living Room Lamp"), "living-room-lamp");
        assert_eq!(slugify("front/door"), "front-door");
        assert_eq!(slugify("  ..  "), "device");
        assert_eq!(slugify("Küche"), "k-che");
        assert_eq!(slugify("a//b__c"), "a-b-c");
        assert!(slugify(&"x".repeat(500)).len() <= MAX_SLUG_BYTES);
        for raw in ["../etc/passwd", "..", ".", "/", "a b/c"] {
            let slug = slugify(raw);
            assert!(
                ThingKey::new(format!("{slug}/switch")).is_ok(),
                "{raw} must slug into a usable key"
            );
        }
    }

    #[test]
    fn codec_replaces_a_malformed_prefix_with_the_default() {
        assert_eq!(ZigbeeCodec::new("zigbee2mqtt/").prefix(), "zigbee2mqtt");
        assert_eq!(ZigbeeCodec::new("").prefix(), "zigbee2mqtt");
        assert_eq!(ZigbeeCodec::new("a/#").prefix(), "zigbee2mqtt");
        assert_eq!(ZigbeeCodec::new("home/zigbee").prefix(), "zigbee2mqtt");
    }

    #[test]
    fn subscription_filters_cover_the_grammar() {
        assert_eq!(
            codec().subscription_filters(),
            vec![
                "zigbee2mqtt/bridge/state".to_string(),
                "zigbee2mqtt/bridge/devices".to_string(),
                "zigbee2mqtt/+".to_string(),
                "zigbee2mqtt/+/availability".to_string(),
                "zigbee2mqtt/zcl/+/+".to_string(),
            ]
        );
    }

    #[test]
    fn inventory_maps_exposes_onto_capabilities_and_keys() {
        let (state, deltas) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", INVENTORY),
            )
            .expect("inventory decodes");

        assert_eq!(state.device_count(), 2);
        let lamp = state.device_by_slug("living-room-lamp").expect("lamp");
        assert_eq!(lamp.class(), ZigbeeDeviceClass::Light);
        assert!(lamp.capabilities.contains(&ZigbeeCapability::Brightness));
        assert!(lamp.capabilities.contains(&ZigbeeCapability::ColorTemp));
        assert_eq!(lamp.model.as_deref(), Some("LED1545G12"));

        let lock = state.device_by_slug("front-door").expect("lock");
        assert_eq!(lock.class(), ZigbeeDeviceClass::Lock);
        assert!(lock.capabilities.contains(&ZigbeeCapability::Lock));
        assert!(lock.capabilities.contains(&ZigbeeCapability::Battery));

        // Discovery alone mounts availability only: nothing is invented for a device that has
        // not reported state yet.
        assert_eq!(
            upsert_state(&deltas, "living-room-lamp/availability"),
            Some(json!({ "status": "up" }))
        );
        assert!(upsert_state(&deltas, "living-room-lamp/switch").is_none());
        assert!(upsert_state(&deltas, "front-door/lock").is_none());
    }

    #[test]
    fn state_documents_become_capability_upserts() {
        let (state, _) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", INVENTORY),
            )
            .expect("inventory decodes");
        let (next, deltas) = codec()
            .decode_frame(
                &state,
                frame(
                    "zigbee2mqtt/Living Room Lamp",
                    r#"{"state":"ON","brightness":127,"color_temp":370,"linkquality":120}"#,
                ),
            )
            .expect("state decodes");

        assert_eq!(
            upsert_state(&deltas, "living-room-lamp/switch"),
            Some(json!({ "on": true }))
        );
        assert_eq!(
            upsert_state(&deltas, "living-room-lamp/brightness"),
            Some(json!({ "level": 0.5 }))
        );
        assert_eq!(
            upsert_state(&deltas, "living-room-lamp/color-temp"),
            Some(json!({ "kelvin": 2703, "mireds": 370 }))
        );
        assert_eq!(next.device_count(), 2);
    }

    #[test]
    fn a_cover_without_a_position_or_a_word_publishes_nothing() {
        let fields: BTreeMap<String, Value> = BTreeMap::new();
        assert_eq!(capability_state(ZigbeeCapability::Cover, &fields), None);

        let mut fields = BTreeMap::new();
        fields.insert("position".to_string(), json!(40));
        assert_eq!(
            capability_state(ZigbeeCapability::Cover, &fields),
            Some(json!({ "position": 0.4 }))
        );

        let mut fields = BTreeMap::new();
        fields.insert("state".to_string(), json!("OPEN"));
        assert_eq!(
            capability_state(ZigbeeCapability::Cover, &fields),
            Some(json!({ "state": "open" }))
        );

        // An out-of-range position is not a position.
        let mut fields = BTreeMap::new();
        fields.insert("position".to_string(), json!(140));
        assert_eq!(capability_state(ZigbeeCapability::Cover, &fields), None);
    }

    #[test]
    fn an_unclassifiable_lock_state_publishes_nothing() {
        let mut fields = BTreeMap::new();
        fields.insert("lock_state".to_string(), json!("weird"));
        assert_eq!(capability_state(ZigbeeCapability::Lock, &fields), None);

        let mut fields = BTreeMap::new();
        fields.insert("lock_state".to_string(), json!("unlocked"));
        assert_eq!(
            capability_state(ZigbeeCapability::Lock, &fields),
            Some(json!({ "locked": false, "state": "unlocked" }))
        );
    }

    #[test]
    fn sensor_states_use_the_canonical_payload_fields() {
        let mut fields = BTreeMap::new();
        fields.insert("contact".to_string(), json!(true));
        fields.insert("occupancy".to_string(), json!(false));
        fields.insert("temperature".to_string(), json!(21.25));
        fields.insert("humidity".to_string(), json!(48.5));
        fields.insert("illuminance_lux".to_string(), json!(310));
        fields.insert("water_leak".to_string(), json!(false));
        fields.insert("smoke".to_string(), json!(false));
        fields.insert("carbon_monoxide".to_string(), json!(false));
        fields.insert("battery".to_string(), json!(15));

        assert_eq!(
            capability_state(ZigbeeCapability::Contact, &fields),
            Some(json!({ "open": false }))
        );
        assert_eq!(
            capability_state(ZigbeeCapability::Occupancy, &fields),
            Some(json!({ "occupied": false }))
        );
        assert_eq!(
            capability_state(ZigbeeCapability::Temperature, &fields),
            Some(json!({ "celsius": 21.25 }))
        );
        assert_eq!(
            capability_state(ZigbeeCapability::Humidity, &fields),
            Some(json!({ "percent": 48.5 }))
        );
        assert_eq!(
            capability_state(ZigbeeCapability::Illuminance, &fields),
            Some(json!({ "lux": 310.0 }))
        );
        assert_eq!(
            capability_state(ZigbeeCapability::Leak, &fields),
            Some(json!({ "detected": false }))
        );
        assert_eq!(
            capability_state(ZigbeeCapability::Smoke, &fields),
            Some(json!({ "detected": false }))
        );
        assert_eq!(
            capability_state(ZigbeeCapability::Co, &fields),
            Some(json!({ "detected": false }))
        );
        assert_eq!(
            capability_state(ZigbeeCapability::Battery, &fields),
            Some(json!({ "level": 15.0, "low": true }))
        );
        assert_eq!(
            capability_state(ZigbeeCapability::Motion, &fields),
            None,
            "motion is never inferred from occupancy"
        );
    }

    #[test]
    fn canonical_colours_and_dual_temperature_encode() {
        for value in [json!({"hex":"#00ff00"}), json!({"r":0,"g":255,"b":0})] {
            assert_eq!(
                encode_capability_command(ZigbeeCapability::Color, &value).unwrap(),
                json!({"color":{"hue":120.0,"saturation":100.0}})
            );
        }
        assert_eq!(
            encode_capability_command(
                ZigbeeCapability::ColorTemp,
                &json!({"mireds":250,"kelvin":5000})
            )
            .unwrap(),
            json!({"color_temp":250})
        );
        let fields = BTreeMap::from([
            ("hue".into(), json!(180.0)),
            ("saturation".into(), json!(0.5)),
        ]);
        assert!(capabilities_from_fields(&fields).contains(&ZigbeeCapability::Color));
        assert_eq!(
            color_state(&fields),
            Some(json!({"hue":180.0,"saturation":0.5}))
        );
    }

    #[test]
    fn colour_state_accepts_hue_saturation_and_chromaticity() {
        let mut fields = BTreeMap::new();
        fields.insert(
            "color".to_string(),
            json!({ "hue": 120.0, "saturation": 50.0 }),
        );
        assert_eq!(
            capability_state(ZigbeeCapability::Color, &fields),
            Some(json!({ "hue": 120.0, "saturation": 0.5 })),
            "the bridge's percent is the shared 0.0 to 1.0"
        );

        let mut fields = BTreeMap::new();
        fields.insert("color".to_string(), json!({ "x": 0.3, "y": 0.6 }));
        let Some(Value::Object(map)) = capability_state(ZigbeeCapability::Color, &fields) else {
            panic!("chromaticity must produce a colour payload");
        };
        assert!(map.contains_key("hue"));
        assert!(map.contains_key("saturation"));

        // Degenerate chromaticity never panics and never produces a non-finite reading.
        assert_eq!(xy_to_hue_saturation(0.0, 0.0), (0.0, 0.0));
        assert_eq!(xy_to_hue_saturation(f64::NAN, 0.5), (0.0, 0.0));
    }

    #[test]
    fn a_barrier_never_keeps_a_standard_switch() {
        let mut capabilities = BTreeSet::from([
            ZigbeeCapability::Switch,
            ZigbeeCapability::Lock,
            ZigbeeCapability::Battery,
        ]);
        normalize_capabilities(&mut capabilities);
        assert!(!capabilities.contains(&ZigbeeCapability::Switch));
        assert!(capabilities.contains(&ZigbeeCapability::Lock));

        let mut capabilities = BTreeSet::from([ZigbeeCapability::Switch, ZigbeeCapability::Cover]);
        normalize_capabilities(&mut capabilities);
        assert!(!capabilities.contains(&ZigbeeCapability::Switch));

        // A lock that reports its bolt under `state` therefore has no switch to command.
        let (state, _) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", INVENTORY),
            )
            .expect("inventory decodes");
        let (state, _) = codec()
            .decode_frame(
                &state,
                frame("zigbee2mqtt/front-door", r#"{"state":"LOCK"}"#),
            )
            .expect("state decodes");
        assert!(matches!(
            codec().encode_command(
                &state,
                &key("front-door/switch"),
                command(SWITCH_SCHEMA_TAG, json!({ "on": true }))
            ),
            Err(AlgebraError::UnknownThing { .. })
        ));
    }

    #[test]
    fn a_metered_switch_also_projects_an_outlet() {
        let (state, deltas) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame(
                    "zigbee2mqtt/desk-plug",
                    r#"{"state":"ON","power":12.5,"energy":1.25}"#,
                ),
            )
            .expect("state decodes");
        let device = state.device_by_slug("desk-plug").expect("plug");
        assert_eq!(device.class(), ZigbeeDeviceClass::Plug);
        assert_eq!(
            upsert_state(&deltas, "desk-plug/outlet"),
            Some(json!({ "on": true, "in_use": true }))
        );
        assert_eq!(
            upsert_state(&deltas, "desk-plug/power"),
            Some(json!({ "watts": 12.5 }))
        );
        assert_eq!(
            upsert_state(&deltas, "desk-plug/energy"),
            Some(json!({ "kwh": 1.25, "cumulative": true }))
        );
    }

    #[test]
    fn a_button_press_is_an_event_not_state() {
        let (state, deltas) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/remote", r#"{"action":"double"}"#),
            )
            .expect("state decodes");
        assert!(deltas.iter().any(|delta| matches!(
            delta,
            ThingDelta::Emit { key, schema, payload }
                if key.as_str() == "remote/button"
                    && schema.as_str() == BUTTON_SCHEMA_TAG
                    && payload == &json!({ "action": "double_press" })
        )));
        assert!(upsert_state(&deltas, "remote/button").is_none());

        let mut replay = frame("zigbee2mqtt/remote", r#"{"action":"double"}"#);
        replay.retained = true;
        for next in [
            replay,
            frame("zigbee2mqtt/remote", r#"{"battery":95}"#),
            frame("zigbee2mqtt/remote", r#"{"action":"single?"}"#),
        ] {
            let (_, deltas) = codec().decode_frame(&state, next).unwrap();
            assert!(!deltas.iter().any(|d| matches!(d, ThingDelta::Emit { .. })));
        }
    }

    #[test]
    fn availability_and_bridge_state_fold_into_availability_things() {
        let (state, _) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", INVENTORY),
            )
            .expect("inventory decodes");

        let (state, deltas) = codec()
            .decode_frame(
                &state,
                frame(
                    "zigbee2mqtt/front-door/availability",
                    r#"{"state":"offline"}"#,
                ),
            )
            .expect("availability decodes");
        assert_eq!(
            upsert_state(&deltas, "front-door/availability"),
            Some(json!({ "status": "down" }))
        );

        let (state, deltas) = codec()
            .decode_frame(&state, frame("zigbee2mqtt/bridge/state", "offline"))
            .expect("bridge state decodes");
        assert_eq!(state.bridge_online, Some(false));
        assert_eq!(
            upsert_state(&deltas, "living-room-lamp/availability"),
            Some(json!({ "status": "down" }))
        );

        // A device-level report wins over the bridge.
        let (_, deltas) = codec()
            .decode_frame(
                &state,
                frame("zigbee2mqtt/front-door/availability", "online"),
            )
            .expect("availability decodes");
        assert_eq!(
            upsert_state(&deltas, "front-door/availability"),
            Some(json!({ "status": "up" }))
        );
    }

    #[test]
    fn a_device_that_leaves_the_inventory_is_removed() {
        let (state, _) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", INVENTORY),
            )
            .expect("inventory decodes");
        let (state, _) = codec()
            .decode_frame(
                &state,
                frame("zigbee2mqtt/front-door", r#"{"state":"LOCK","battery":90}"#),
            )
            .expect("state decodes");

        let (next, deltas) = codec()
            .decode_frame(
                &state,
                frame(
                    "zigbee2mqtt/bridge/devices",
                    r#"[{ "friendly_name": "front-door" }]"#,
                ),
            )
            .expect("inventory decodes");
        assert_eq!(next.device_count(), 1);
        let removed: Vec<&str> = deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Remove { key } => Some(key.as_str()),
                _ => None,
            })
            .collect();
        assert!(removed.contains(&"living-room-lamp/availability"));
        assert!(removed.contains(&"living-room-lamp/switch"));
    }

    #[test]
    fn slug_collisions_are_resolved_deterministically() {
        let inventory = r#"[
            { "friendly_name": "Lamp" },
            { "friendly_name": "lamp" },
            { "friendly_name": "LAMP" }
        ]"#;
        let (state, _) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", inventory),
            )
            .expect("inventory decodes");
        let mut slugs: Vec<&str> = state.slugs.keys().map(String::as_str).collect();
        slugs.sort_unstable();
        assert_eq!(slugs, vec!["lamp", "lamp-2", "lamp-3"]);
    }

    #[test]
    fn native_zcl_frames_fold_into_the_same_state() {
        let (state, _) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", INVENTORY),
            )
            .expect("inventory decodes");

        // On/Off report: frame control 0x18, sequence 1, command 0x0A, attribute 0x0000,
        // boolean true.
        let mut payload = vec![0x18, 0x01, 0x0A];
        payload.extend_from_slice(&0x0000u16.to_le_bytes());
        payload.push(zcl::DATA_TYPE_BOOLEAN);
        payload.push(1);

        let (next, deltas) = codec()
            .decode_frame(
                &state,
                ZigbeeFrame {
                    topic: "zigbee2mqtt/zcl/0006/Living Room Lamp".to_string(),
                    payload,
                    retained: false,
                },
            )
            .expect("zcl frame decodes");
        assert_eq!(
            upsert_state(&deltas, "living-room-lamp/switch"),
            Some(json!({ "on": true }))
        );
        assert_eq!(next.device_count(), 2);
    }

    #[test]
    fn an_ias_zone_notification_maps_onto_the_declared_alarm() {
        let inventory = r#"[
            {
                "friendly_name": "leak-sensor",
                "definition": {
                    "exposes": [
                        { "type": "binary", "name": "water_leak", "property": "water_leak", "access": 1 }
                    ]
                }
            }
        ]"#;
        let (state, _) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", inventory),
            )
            .expect("inventory decodes");

        let mut payload = vec![0x19, 0x02, 0x00];
        payload.extend_from_slice(&0x0001u16.to_le_bytes());
        payload.push(0x00);
        payload.push(0x01);
        payload.extend_from_slice(&0x0000u16.to_le_bytes());

        let (_, deltas) = codec()
            .decode_frame(
                &state,
                ZigbeeFrame {
                    topic: "zigbee2mqtt/zcl/0500/leak-sensor".to_string(),
                    payload,
                    retained: false,
                },
            )
            .expect("zcl frame decodes");
        assert_eq!(
            upsert_state(&deltas, "leak-sensor/leak"),
            Some(json!({ "detected": true }))
        );
    }

    #[test]
    fn oversized_and_malformed_frames_are_errors() {
        let codec = codec().with_limits(8, 8, 16);
        let err = codec
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", "[]"),
            )
            .err();
        assert!(err.is_none(), "an empty inventory is valid");

        let big = ZigbeeFrame {
            topic: "zigbee2mqtt/kitchen".to_string(),
            payload: vec![b'{'; 32],
            retained: false,
        };
        assert!(matches!(
            codec.decode_frame(&ZigbeeState::default(), big),
            Err(AlgebraError::Decode { .. })
        ));

        let long_topic = ZigbeeFrame {
            topic: format!("zigbee2mqtt/{}", "x".repeat(MAX_TOPIC_BYTES)),
            payload: b"{}".to_vec(),
            retained: false,
        };
        assert!(matches!(
            codec.decode_frame(&ZigbeeState::default(), long_topic),
            Err(AlgebraError::Decode { .. })
        ));

        assert!(matches!(
            codec.decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/kitchen", "not json")
            ),
            Err(AlgebraError::Decode { .. })
        ));
        assert!(matches!(
            codec.decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", "{}")
            ),
            Err(AlgebraError::Decode { .. })
        ));
        assert!(matches!(
            codec.decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/kitchen/availability", "maybe")
            ),
            Err(AlgebraError::Decode { .. })
        ));
    }

    #[test]
    fn the_device_bound_is_enforced_without_growing_state() {
        let codec = codec().with_limits(1, 8, MAX_PAYLOAD_BYTES);
        let (state, _) = codec
            .decode_frame(
                &ZigbeeState::default(),
                frame(
                    "zigbee2mqtt/bridge/devices",
                    r#"[{ "friendly_name": "one" }, { "friendly_name": "two" }]"#,
                ),
            )
            .expect("inventory decodes");
        assert_eq!(state.device_count(), 1);

        let (next, deltas) = codec
            .decode_frame(&state, frame("zigbee2mqtt/three", r#"{"state":"ON"}"#))
            .expect("state decodes");
        assert_eq!(next.device_count(), 1);
        assert!(deltas.is_empty());
    }

    #[test]
    fn commands_encode_to_set_topics() {
        let (state, _) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", INVENTORY),
            )
            .expect("inventory decodes");
        let (state, _) = codec()
            .decode_frame(
                &state,
                frame(
                    "zigbee2mqtt/Living Room Lamp",
                    r#"{"state":"ON","brightness":10}"#,
                ),
            )
            .expect("state decodes");

        let published = codec()
            .encode_command(
                &state,
                &key("living-room-lamp/switch"),
                command(SWITCH_SCHEMA_TAG, json!({ "on": false })),
            )
            .expect("command encodes");
        assert_eq!(published.topic, "zigbee2mqtt/Living Room Lamp/set");
        assert_eq!(published.payload, br#"{"state":"OFF"}"#.to_vec());
        assert!(!published.retained);

        let published = codec()
            .encode_command(
                &state,
                &key("living-room-lamp/brightness"),
                command(BRIGHTNESS_SCHEMA_TAG, json!({ "level": 0.5 })),
            )
            .expect("command encodes");
        assert_eq!(
            serde_json::from_slice::<Value>(&published.payload).expect("json"),
            json!({ "brightness": 127, "state": "ON" })
        );

        let published = codec()
            .encode_command(
                &state,
                &key("living-room-lamp/color-temp"),
                command(COLOR_TEMP_SCHEMA_TAG, json!({ "kelvin": 2700 })),
            )
            .expect("command encodes");
        assert_eq!(
            serde_json::from_slice::<Value>(&published.payload).expect("json"),
            json!({ "color_temp": 370 })
        );
    }

    #[test]
    fn critical_commands_encode_to_their_own_verbs() {
        let (state, _) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", INVENTORY),
            )
            .expect("inventory decodes");
        let (state, _) = codec()
            .decode_frame(
                &state,
                frame("zigbee2mqtt/front-door", r#"{"state":"LOCK"}"#),
            )
            .expect("state decodes");

        let published = codec()
            .encode_command(
                &state,
                &key("front-door/lock"),
                command(LOCK_SCHEMA_TAG, json!({ "locked": true })),
            )
            .expect("command encodes");
        assert_eq!(
            serde_json::from_slice::<Value>(&published.payload).expect("json"),
            json!({ "state": "LOCK" })
        );
    }

    #[test]
    fn cover_commands_refuse_an_action_combined_with_a_position() {
        let mut state = ZigbeeState::default();
        let mut device = ZigbeeDevice {
            friendly_name: "garage".to_string(),
            slug: "garage".to_string(),
            ..ZigbeeDevice::default()
        };
        device.capabilities.insert(ZigbeeCapability::Cover);
        state.devices.insert("garage".to_string(), device);
        state
            .slugs
            .insert("garage".to_string(), "garage".to_string());

        let err = codec()
            .encode_command(
                &state,
                &key("garage/cover"),
                command(
                    COVER_SCHEMA_TAG,
                    json!({ "action": "open", "position": 0.5 }),
                ),
            )
            .expect_err("both fields must be refused");
        assert!(matches!(err, AlgebraError::UnsupportedCommand { .. }));

        let published = codec()
            .encode_command(
                &state,
                &key("garage/cover"),
                command(COVER_SCHEMA_TAG, json!({ "position": 0.25 })),
            )
            .expect("command encodes");
        assert_eq!(
            serde_json::from_slice::<Value>(&published.payload).expect("json"),
            json!({ "position": 25 })
        );
    }

    #[test]
    fn commands_are_refused_for_unknown_keys_schemas_and_readings() {
        let (state, _) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", INVENTORY),
            )
            .expect("inventory decodes");

        assert!(matches!(
            codec().encode_command(
                &state,
                &key("nope/switch"),
                command(SWITCH_SCHEMA_TAG, json!({ "on": true }))
            ),
            Err(AlgebraError::UnknownThing { .. })
        ));
        assert!(matches!(
            codec().encode_command(
                &state,
                &key("living-room-lamp"),
                command(SWITCH_SCHEMA_TAG, json!({ "on": true }))
            ),
            Err(AlgebraError::UnknownThing { .. })
        ));
        // The lamp declares brightness, but the request arrived on switch@1 for the wrong key.
        assert!(matches!(
            codec().encode_command(
                &state,
                &key("living-room-lamp/brightness"),
                command(SWITCH_SCHEMA_TAG, json!({ "on": true }))
            ),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
        // A reading is never commandable.
        assert!(matches!(
            codec().encode_command(
                &state,
                &key("front-door/battery"),
                command(BATTERY_SCHEMA_TAG, json!({ "level": 50 }))
            ),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
        // A malformed payload is refused rather than coerced.
        assert!(matches!(
            codec().encode_command(
                &state,
                &key("living-room-lamp/switch"),
                command(SWITCH_SCHEMA_TAG, json!({ "on": "yes" }))
            ),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
        assert!(matches!(
            codec().encode_command(
                &state,
                &key("living-room-lamp/brightness"),
                command(BRIGHTNESS_SCHEMA_TAG, json!({ "level": 4.0 }))
            ),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
    }

    #[test]
    fn decoding_replays_identically() {
        let first = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", INVENTORY),
            )
            .expect("inventory decodes");
        let replay = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", INVENTORY),
            )
            .expect("inventory decodes");
        assert_eq!(first, replay);

        let (state, _) = first;
        let next_frame = frame("zigbee2mqtt/Living Room Lamp", r#"{"state":"ON"}"#);
        let a = codec()
            .decode_frame(&state, next_frame.clone())
            .expect("state decodes");
        let b = codec()
            .decode_frame(&state, next_frame)
            .expect("state decodes");
        assert_eq!(a, b);
    }

    #[test]
    fn capability_metadata_is_consistent() {
        for capability in ZigbeeCapability::ALL {
            assert_eq!(
                ZigbeeCapability::from_key_segment(capability.key_segment()),
                Some(capability)
            );
            assert_eq!(
                ZigbeeCapability::from_schema_tag(capability.schema_tag()),
                Some(capability)
            );
            assert!(SchemaTag::new(capability.schema_tag()).is_ok());
            assert!(capability_key("device", capability).is_ok());
        }
        assert!(ZigbeeCapability::Lock.is_critical());
        assert!(ZigbeeCapability::Cover.is_critical());
        assert!(!ZigbeeCapability::Blind.is_critical());
        assert!(!ZigbeeCapability::Smoke.is_critical());
        assert!(!ZigbeeCapability::Button.is_commandable());
        assert!(ZigbeeCapability::Lock.is_commandable());
    }

    #[test]
    fn keys_round_trip() {
        let key = capability_key("lamp", ZigbeeCapability::ColorTemp).expect("key");
        assert_eq!(key.as_str(), "lamp/color-temp");
        assert_eq!(
            parse_capability_key(&key),
            Some(("lamp".to_string(), ZigbeeCapability::ColorTemp))
        );
        let availability = availability_key("lamp").expect("key");
        assert_eq!(
            parse_availability_key(&availability),
            Some("lamp".to_string())
        );
        assert_eq!(parse_capability_key(&availability), None);
    }

    #[test]
    fn a_state_only_device_is_tracked_without_an_inventory() {
        let (state, deltas) = codec()
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/sensor", r#"{"temperature":20.5,"battery":80}"#),
            )
            .expect("state decodes");
        let device = state.device_by_slug("sensor").expect("sensor");
        assert_eq!(device.class(), ZigbeeDeviceClass::Sensor);
        assert_eq!(
            upsert_state(&deltas, "sensor/temperature"),
            Some(json!({ "celsius": 20.5 }))
        );
        assert_eq!(
            upsert_state(&deltas, "sensor/battery"),
            Some(json!({ "level": 80.0, "low": false }))
        );
    }

    #[test]
    fn unusable_device_names_never_reach_a_topic() {
        let codec = codec();
        let mut state = ZigbeeState::default();
        let device = ZigbeeDevice {
            friendly_name: "bad/name".to_string(),
            slug: "bad-name".to_string(),
            capabilities: BTreeSet::from([ZigbeeCapability::Switch]),
            ..ZigbeeDevice::default()
        };
        state.devices.insert("bad/name".to_string(), device);
        state
            .slugs
            .insert("bad-name".to_string(), "bad/name".to_string());
        assert!(matches!(
            codec.encode_command(
                &state,
                &key("bad-name/switch"),
                command(SWITCH_SCHEMA_TAG, json!({ "on": true }))
            ),
            Err(AlgebraError::Encode { .. })
        ));
    }

    #[test]
    fn classification_covers_every_standard_device_class() {
        let of = |capabilities: &[ZigbeeCapability]| -> ZigbeeDeviceClass {
            classify(&capabilities.iter().copied().collect())
        };
        assert_eq!(
            of(&[ZigbeeCapability::Switch, ZigbeeCapability::Brightness]),
            ZigbeeDeviceClass::Light
        );
        assert_eq!(
            of(&[ZigbeeCapability::Switch, ZigbeeCapability::Power]),
            ZigbeeDeviceClass::Plug
        );
        assert_eq!(of(&[ZigbeeCapability::Switch]), ZigbeeDeviceClass::Switch);
        assert_eq!(of(&[ZigbeeCapability::Lock]), ZigbeeDeviceClass::Lock);
        assert_eq!(of(&[ZigbeeCapability::Cover]), ZigbeeDeviceClass::Cover);
        assert_eq!(of(&[ZigbeeCapability::Blind]), ZigbeeDeviceClass::Cover);
        assert_eq!(
            of(&[ZigbeeCapability::Thermostat]),
            ZigbeeDeviceClass::Thermostat
        );
        assert_eq!(of(&[ZigbeeCapability::Contact]), ZigbeeDeviceClass::Sensor);
        assert_eq!(of(&[ZigbeeCapability::Button]), ZigbeeDeviceClass::Button);
        assert_eq!(of(&[]), ZigbeeDeviceClass::Unknown);
    }

    #[test]
    fn thermostat_state_and_command_agree_on_words() {
        let mut fields = BTreeMap::new();
        fields.insert("local_temperature".to_string(), json!(19.5));
        fields.insert("current_heating_setpoint".to_string(), json!(21.0));
        fields.insert("system_mode".to_string(), json!("heat"));
        fields.insert("running_state".to_string(), json!("heating"));
        assert_eq!(
            capability_state(ZigbeeCapability::Thermostat, &fields),
            Some(json!({
                "current_celsius": 19.5,
                "target_celsius": 21.0,
                "mode": "heat",
                "hvac_action": "heating"
            }))
        );

        let mut state = ZigbeeState::default();
        let device = ZigbeeDevice {
            friendly_name: "hall".to_string(),
            slug: "hall".to_string(),
            capabilities: BTreeSet::from([ZigbeeCapability::Thermostat]),
            ..ZigbeeDevice::default()
        };
        state.devices.insert("hall".to_string(), device);
        state.slugs.insert("hall".to_string(), "hall".to_string());

        let published = codec()
            .encode_command(
                &state,
                &key("hall/thermostat"),
                command(
                    THERMOSTAT_SCHEMA_TAG,
                    json!({ "target_celsius": 21.5, "mode": "auto" }),
                ),
            )
            .expect("command encodes");
        assert_eq!(
            serde_json::from_slice::<Value>(&published.payload).expect("json"),
            json!({ "current_heating_setpoint": 21.5, "system_mode": "auto" })
        );

        assert!(matches!(
            codec().encode_command(
                &state,
                &key("hall/thermostat"),
                command(THERMOSTAT_SCHEMA_TAG, json!({ "mode": "turbo" }))
            ),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
    }

    #[test]
    fn commands_deserialize_from_the_bus_shape() {
        let parsed: ZigbeeCommand =
            serde_json::from_str(r#"{"schema":"switch@1","payload":{"on":true}}"#)
                .expect("command deserializes");
        assert_eq!(parsed.schema.as_str(), SWITCH_SCHEMA_TAG);
        assert_eq!(parsed.payload, json!({ "on": true }));
        assert!(serde_json::from_str::<ZigbeeCommand>(r#"{"schema":"switch@1"}"#).is_err());
        assert!(
            serde_json::from_str::<ZigbeeCommand>(r#"{"schema":"switch","payload":{}}"#).is_err()
        );
    }
}
