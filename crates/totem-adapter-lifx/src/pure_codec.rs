//! Pure functional core of the LIFX local LAN UDP adapter.
//!
//! Every decision this adapter makes lives here: which Totem paths exist, which schemas a Thing
//! publishes, what a `switch@1` / `brightness@1` / `color@1` / `color_temp@1` Request turns into
//! on the wire, and which facts a device reply becomes. Nothing else does. The module is a total
//! function from values to values — no socket, no clock, no locks, no interior mutability, no
//! randomness, no logging, no filesystem and no code path that can abort the process — so a
//! recorded sequence of inputs replays to exactly the same effects.
//!
//! # Algebra
//!
//! ```text
//! (LifxState, LifxInput) -> (LifxState, Vec<LifxEffect>)
//! ```
//!
//! published both as the free function [`reduce`] and as the stateful wrapper [`LifxReducer`].
//! Determinism is structural: every collection is ordered (`BTreeMap` / `BTreeSet`), sequence
//! numbers come from a counter in the state rather than from a clock or a random source, and
//! every string that reaches a path is built from a fixed literal plus a sanitised slug.
//!
//! # Untrusted input
//!
//! Two kinds of untrusted input arrive here and both are contained:
//!
//! - **Device bytes.** A label is a 32-byte field from the network; it only ever reaches a Totem
//!   path through [`slugify_segment`], which keeps ASCII alphanumerics and `-` and nothing else.
//!   A device address is only recorded when [`LifxEndpoint::is_local`] says it is a private,
//!   loopback or link-local IPv4 literal, so a device that answers from a public address never
//!   becomes a destination this adapter will send to.
//! - **Request payloads.** Every numeric Request value is clamped or wrapped by the conversions
//!   below before it is encoded, so a hostile or buggy payload cannot produce an out-of-range
//!   wire value.
//!
//! # Safety class
//!
//! A LIFX light is a lamp. This adapter exposes no lock, cover, valve or alarm, so every schema
//! it publishes stays in the standard safety class — see [`crate::schemas::LIFX_SAFETY_CLASS`].
//! Nothing here is a reason to introduce a critical schema, and nothing here silently
//! downgrades one either.

use std::collections::{BTreeMap, BTreeSet};

use totem_adapter_sdk::{BrightnessState, ColorTempState, SwitchState};

use crate::packet::{
    encode_packet_vec, Hsbk, Label, LifxPayload, MacAddress, MessageType, PacketHeader,
    TargetField,
};
use crate::schemas::ColorState;

/// Upper bound on how many devices this projection tracks; later devices are ignored.
pub const MAX_DEVICES: usize = 256;
/// Upper bound on how many zones one multizone device may report; later indices are ignored.
pub const MAX_ZONES_PER_DEVICE: usize = 128;
/// Ceiling on how many distinct paths may ever be allocated.
///
/// Paths are never freed, so a device that keeps renaming itself cannot grow the bookkeeping
/// without bound. Once this many paths exist, a *new* path is refused; an existing one still
/// works.
pub const MAX_TOTAL_PATHS: usize = 4096;
/// Highest numeric suffix tried when a slug is already taken.
pub const MAX_PATH_SUFFIX: u32 = 64;
/// Longest slug, in characters, that a device label may produce.
pub const MAX_SLUG_CHARS: usize = 32;
/// How many characters of a device label are inspected before slugging.
pub const MAX_LABEL_CHARS: usize = 64;
/// Upper bound on discovery probes emitted by one [`LifxInput::Discover`] step.
pub const MAX_DISCOVERY_PROBES: usize = 16;
/// Upper bound on poll probes emitted by one [`LifxInput::PollTick`] step.
pub const MAX_POLL_PROBES: usize = 512;
/// Last zone index asked for when probing a device for zones.
pub const ZONE_PROBE_END: u8 = 255;
/// `SetColorZones` apply mode meaning "apply now".
pub const ZONE_APPLY_IMMEDIATE: u8 = 1;
/// Wire power level meaning "on".
pub const POWER_ON: u16 = 65_535;
/// Wire power level meaning "off".
pub const POWER_OFF: u16 = 0;
/// Lowest colour temperature a LIFX device accepts, in Kelvin.
pub const KELVIN_MIN: u16 = 1500;
/// Highest colour temperature a LIFX device accepts, in Kelvin.
pub const KELVIN_MAX: u16 = 9000;
/// Default transition duration, in milliseconds, for commands this adapter sends.
pub const DEFAULT_TRANSITION_MS: u32 = 250;
/// Path segment holding the per-zone Things of a multizone device.
pub const ZONES_SEGMENT: &str = "zones";
/// Slug used when a device label yields nothing usable.
pub const FALLBACK_SLUG: &str = "light";
/// Error code returned when a Request targets a path with no mounted LIFX target.
pub const CODE_NOT_FOUND: &str = "resource_not_found";
/// Error code returned when the mounted target cannot do what the Request asks for.
pub const CODE_UNSUPPORTED: &str = "unsupported_capability";
/// Error code returned when a device has no usable address on record.
pub const CODE_UNREACHABLE: &str = "device_unreachable";
/// Error code returned when a device did not answer a command in time.
pub const CODE_TIMEOUT: &str = "device_timeout";
/// Error code returned when a command could not be encoded.
pub const CODE_ENCODE: &str = "protocol_error";

/// One device address this adapter may send to.
///
/// A `String` host rather than a socket type: this module never touches the platform's socket
/// or address types, and a dotted-quad literal is enough to decide whether a destination is
/// local.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LifxEndpoint {
    /// Dotted-quad IPv4 literal (or `::1`).
    pub host: String,
    /// UDP port.
    pub port: u16,
}

impl LifxEndpoint {
    /// Builds an endpoint from a host literal and a port.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    /// Returns `true` when this endpoint is a private, loopback or link-local address.
    ///
    /// This is the check a *device* endpoint must pass before the reducer will record it or
    /// send to it.
    pub fn is_local(&self) -> bool {
        self.port != 0 && is_local_host(&self.host)
    }

    /// Returns `true` when this endpoint may be used as an explicitly configured destination.
    ///
    /// Same as [`LifxEndpoint::is_local`] plus the limited broadcast address, which discovery
    /// needs and which can never name a device.
    pub fn is_permitted_destination(&self) -> bool {
        self.port != 0 && (is_local_host(&self.host) || is_broadcast_host(&self.host))
    }

    /// Returns a stable `host:port` key for logs and correlation.
    pub fn key(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Parses a strict dotted-quad IPv4 literal into its four octets.
///
/// Strict on purpose: no leading zeros, no port suffix, no whitespace, no shorthand forms — so
/// one string has exactly one meaning and a device-supplied string cannot smuggle a second.
pub fn parse_ipv4_octets(host: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut index = 0usize;
    for part in host.split('.') {
        if index >= 4 {
            return None;
        }
        let bytes = part.as_bytes();
        if bytes.is_empty() || bytes.len() > 3 {
            return None;
        }
        if bytes.len() > 1 && bytes.first() == Some(&b'0') {
            return None;
        }
        let mut value = 0u16;
        for byte in bytes {
            if !byte.is_ascii_digit() {
                return None;
            }
            let digit = u16::from(*byte).saturating_sub(u16::from(b'0'));
            value = value.checked_mul(10)?.checked_add(digit)?;
        }
        if value > 255 {
            return None;
        }
        let slot = octets.get_mut(index)?;
        *slot = value as u8;
        index = index.saturating_add(1);
    }
    if index != 4 {
        return None;
    }
    Some(octets)
}

/// Returns `true` for loopback, RFC 1918 private and RFC 3927 link-local IPv4 addresses.
pub fn is_private_ipv4(octets: [u8; 4]) -> bool {
    let [first, second, _, _] = octets;
    match first {
        10 | 127 => true,
        172 => (16..=31).contains(&second),
        192 => second == 168,
        169 => second == 254,
        _ => false,
    }
}

/// Returns `true` for the IPv4 limited broadcast address.
pub fn is_broadcast_ipv4(octets: [u8; 4]) -> bool {
    octets.iter().all(|octet| *octet == 0xff)
}

/// Returns `true` when `host` is a private, loopback or link-local address literal.
pub fn is_local_host(host: &str) -> bool {
    if host == "::1" {
        return true;
    }
    parse_ipv4_octets(host).map(is_private_ipv4).unwrap_or(false)
}

/// Returns `true` when `host` is the IPv4 limited broadcast literal.
pub fn is_broadcast_host(host: &str) -> bool {
    parse_ipv4_octets(host).map(is_broadcast_ipv4).unwrap_or(false)
}

/// Converts hue in degrees (`0.0..=360.0`, wrapping) to the wire's `0..=65535` range.
pub fn hue_degrees_to_raw(degrees: f64) -> u16 {
    if !degrees.is_finite() {
        return 0;
    }
    let wrapped = degrees.rem_euclid(360.0);
    to_u16_saturating((wrapped / 360.0) * 65_535.0)
}

/// Converts a wire hue (`0..=65535`) to degrees in `0.0..=360.0`.
pub fn raw_to_hue_degrees(raw: u16) -> f64 {
    (f64::from(raw) / 65_535.0) * 360.0
}

/// Converts a `0.0..=1.0` fraction to the wire's `0..=65535` range, clamping out-of-range input.
pub fn unit_to_raw(value: f64) -> u16 {
    if !value.is_finite() {
        return 0;
    }
    to_u16_saturating(value.clamp(0.0, 1.0) * 65_535.0)
}

/// Converts a wire fraction (`0..=65535`) to `0.0..=1.0`.
pub fn raw_to_unit(raw: u16) -> f64 {
    f64::from(raw) / 65_535.0
}

fn to_u16_saturating(value: f64) -> u16 {
    if value <= 0.0 {
        0
    } else if value >= 65_535.0 {
        65_535
    } else {
        value.round() as u16
    }
}

/// Clamps a requested colour temperature into the range a LIFX device accepts.
pub fn clamp_kelvin(kelvin: u32) -> u16 {
    let clamped = kelvin.clamp(u32::from(KELVIN_MIN), u32::from(KELVIN_MAX));
    clamped as u16
}

/// Converts Kelvin to mireds (`1_000_000 / K`), saturating instead of dividing by zero.
pub fn kelvin_to_mireds(kelvin: u32) -> u32 {
    if kelvin == 0 {
        return 0;
    }
    1_000_000u32.saturating_div(kelvin)
}

/// Turns a device label into a single safe Totem path segment.
///
/// Only ASCII alphanumerics survive, lowercased; every other character collapses into a single
/// `-`, leading and trailing dashes are dropped, and the result is capped at
/// [`MAX_SLUG_CHARS`]. A label that yields nothing becomes [`FALLBACK_SLUG`]. Path separators,
/// dots, percent signs and every non-ASCII character are therefore impossible to inject.
pub fn slugify_segment(raw: &str) -> String {
    let mut out = String::new();
    let mut pending_dash = false;
    for ch in raw.chars().take(MAX_LABEL_CHARS) {
        if out.len() >= MAX_SLUG_CHARS {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(ch.to_ascii_lowercase());
        } else {
            pending_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        FALLBACK_SLUG.to_string()
    } else {
        out
    }
}

/// Which Totem schema a mounted LIFX Thing publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LifxSchema {
    /// `switch@1`.
    Switch,
    /// `brightness@1`.
    Brightness,
    /// `color@1`.
    Color,
    /// `color_temp@1`.
    ColorTemp,
}

/// One normalized Totem fact the shell should publish on a mounted Thing.
#[derive(Debug, Clone, PartialEq)]
pub enum LifxFact {
    /// `switch@1` payload.
    Switch(SwitchState),
    /// `brightness@1` payload.
    Brightness(BrightnessState),
    /// `color@1` payload.
    Color(ColorState),
    /// `color_temp@1` payload.
    ColorTemp(ColorTempState),
}

/// A device's light state: colour plus power level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LightState {
    /// Reported colour.
    pub hsbk: Hsbk,
    /// Reported power level; anything non-zero is "on".
    pub power: u16,
}

impl LightState {
    /// Builds a light state from a colour and a power level.
    pub const fn new(hsbk: Hsbk, power: u16) -> Self {
        Self { hsbk, power }
    }

    /// Returns `true` when the device reports a non-zero power level.
    pub fn is_on(&self) -> bool {
        self.power != 0
    }
}

/// One zone's colour plus the device's total zone count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneState {
    /// Total zones the device reports.
    pub count: u8,
    /// Index of this zone.
    pub index: u8,
    /// Reported zone colour.
    pub hsbk: Hsbk,
}

/// The state a device reply carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedState {
    /// A full light state (`State`).
    Light(LightState),
    /// A power level only (`StatePower`).
    Power(u16),
    /// One zone (`StateZone`).
    Zone(ZoneState),
}

/// What a Request asked for, kept so a reply can be confirmed against it.
#[derive(Debug, Clone, PartialEq)]
pub enum CommandIntent {
    /// `switch@1`.
    Switch {
        /// Requested power state.
        on: bool,
    },
    /// `brightness@1`.
    Brightness {
        /// Requested level in `0.0..=1.0`.
        level: f64,
    },
    /// `color@1`.
    Color {
        /// Requested hue in degrees.
        hue: f64,
        /// Requested saturation in `0.0..=1.0`.
        saturation: f64,
    },
    /// `color_temp@1`.
    ColorTemp {
        /// Requested colour temperature in Kelvin.
        kelvin: u32,
    },
}

/// Why a command did not reach a confirmed reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandFailure {
    /// The device did not answer within the bounded retry budget.
    Timeout,
    /// The device has no usable address on record.
    Unreachable,
    /// The mounted target cannot do what was asked.
    Unsupported,
}

impl CommandFailure {
    /// Returns the machine-readable error code for this failure.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Timeout => CODE_TIMEOUT,
            Self::Unreachable => CODE_UNREACHABLE,
            Self::Unsupported => CODE_UNSUPPORTED,
        }
    }

    /// Returns a short human-readable description of this failure.
    pub const fn message(self) -> &'static str {
        match self {
            Self::Timeout => "the device did not answer in time",
            Self::Unreachable => "the device has no usable address",
            Self::Unsupported => "the target does not support this command",
        }
    }
}

/// The Request a datagram was sent for, so the shell can correlate the reply.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandTicket {
    /// Totem path the Request targeted.
    pub path: String,
    /// What the Request asked for.
    pub intent: CommandIntent,
}

/// What a mounted path addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifxTarget {
    /// A whole device.
    Device(MacAddress),
    /// One zone of a multizone device.
    Zone(MacAddress, u8),
}

impl LifxTarget {
    /// Returns the device address behind this target.
    pub const fn mac(self) -> MacAddress {
        match self {
            Self::Device(mac) | Self::Zone(mac, _) => mac,
        }
    }

    /// Returns the zone index when this target is a zone.
    pub const fn zone_index(self) -> Option<u8> {
        match self {
            Self::Device(_) => None,
            Self::Zone(_, index) => Some(index),
        }
    }
}

/// Everything the shell must do, in order, to realise one reducer step.
#[derive(Debug, Clone, PartialEq)]
pub enum LifxEffect {
    /// Mount a Thing at `path`, publishing and accepting `schemas`.
    MountThing {
        /// Totem path to mount.
        path: String,
        /// Schemas the Thing emits and accepts, in order.
        schemas: Vec<LifxSchema>,
    },
    /// Publish one normalized fact on the Thing mounted at `path`.
    EmitFact {
        /// Totem path of the Thing that should publish the fact.
        path: String,
        /// Fact payload.
        fact: LifxFact,
    },
    /// Send one datagram to `endpoint`.
    SendDatagram {
        /// Destination; already checked as local by the reducer.
        endpoint: LifxEndpoint,
        /// Target field the datagram carries, so the shell can correlate a reply.
        target: TargetField,
        /// Sequence number the datagram carries.
        sequence: u8,
        /// Fully encoded datagram.
        bytes: Vec<u8>,
        /// Message type the sender expects back, when it expects one.
        expect: Option<MessageType>,
        /// The Request this datagram serves, when it serves one.
        command: Option<CommandTicket>,
    },
    /// The Request succeeded; the shell confirms with this fact.
    Confirmed {
        /// Confirmed fact payload.
        fact: LifxFact,
    },
    /// The Request failed; the shell answers with this error and performs nothing else.
    Rejected {
        /// Machine-readable error code.
        code: String,
        /// Human-readable error message.
        message: String,
    },
}

/// Everything that can move the projection forward.
#[derive(Debug, Clone, PartialEq)]
pub enum LifxInput {
    /// Probe the given destinations for devices (broadcast or explicitly configured unicast).
    Discover {
        /// Destinations to probe.
        endpoints: Vec<LifxEndpoint>,
    },
    /// A `StateService` reply naming a device and the address it answered from.
    ServiceReply {
        /// Device address from the frame's target field.
        mac: MacAddress,
        /// Address the reply came from.
        endpoint: LifxEndpoint,
        /// Service identifier reported by the device.
        service: u8,
        /// Port reported by the device.
        port: u32,
    },
    /// A `StateLabel` reply.
    LabelReply {
        /// Device address.
        mac: MacAddress,
        /// Raw 32-byte label.
        label: Label,
    },
    /// A `StateVersion` reply.
    VersionReply {
        /// Device address.
        mac: MacAddress,
        /// Vendor identifier.
        vendor: u32,
        /// Product identifier.
        product: u32,
        /// Firmware version.
        version: u32,
    },
    /// A `State` reply.
    StateReply {
        /// Device address.
        mac: MacAddress,
        /// Reported light state.
        state: LightState,
    },
    /// A `StatePower` reply.
    PowerReply {
        /// Device address.
        mac: MacAddress,
        /// Reported power level.
        level: u16,
    },
    /// A `StateZone` reply.
    ZoneReply {
        /// Device address.
        mac: MacAddress,
        /// Reported zone state.
        zone: ZoneState,
    },
    /// The reply to a command this adapter sent.
    CommandReply {
        /// Path the Request targeted.
        path: String,
        /// What the Request asked for.
        intent: CommandIntent,
        /// State the reply carried.
        observed: ObservedState,
    },
    /// A command this adapter sent never produced a reply.
    CommandFailed {
        /// Path the Request targeted.
        path: String,
        /// What the Request asked for.
        intent: CommandIntent,
        /// Why it failed.
        reason: CommandFailure,
    },
    /// A `switch@1` Request.
    SwitchRequest {
        /// Target path.
        path: String,
        /// Requested power state.
        on: bool,
    },
    /// A `brightness@1` Request.
    BrightnessRequest {
        /// Target path.
        path: String,
        /// Requested level in `0.0..=1.0`.
        level: f64,
    },
    /// A `color@1` Request.
    ColorRequest {
        /// Target path.
        path: String,
        /// Requested hue in degrees.
        hue: f64,
        /// Requested saturation in `0.0..=1.0`.
        saturation: f64,
    },
    /// A `color_temp@1` Request.
    ColorTempRequest {
        /// Target path.
        path: String,
        /// Requested colour temperature in Kelvin.
        kelvin: u32,
    },
    /// Time to refresh every known device.
    PollTick,
    /// A mount failed; stop believing this path is mounted.
    Forget {
        /// Path whose mount failed.
        path: String,
    },
}

/// A device's vendor, product and firmware version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceVersion {
    /// Vendor identifier.
    pub vendor: u32,
    /// Product identifier.
    pub product: u32,
    /// Firmware version.
    pub version: u32,
}

/// One tracked device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifxDevice {
    /// Device address.
    pub mac: MacAddress,
    /// Address the device last answered from.
    pub endpoint: Option<LifxEndpoint>,
    /// Service identifier reported by the device.
    pub service: u8,
    /// Port reported by the device.
    pub service_port: u32,
    /// Label as reported, trimmed but otherwise verbatim (never used as a path directly).
    pub label: Option<String>,
    /// Path allocated to this device.
    pub path: Option<String>,
    /// Whether the shell confirmed a mount for `path`.
    pub mounted: bool,
    /// Vendor, product and firmware version, once reported.
    pub version: Option<DeviceVersion>,
    /// Last light state reported.
    pub light: Option<LightState>,
    /// Last light state already turned into facts.
    pub emitted_light: Option<LightState>,
    /// Whether the device has ever reported zones.
    pub multizone: bool,
    /// Total zone count last reported.
    pub zone_count: u8,
    /// Last colour reported per zone.
    pub zones: BTreeMap<u8, Hsbk>,
    /// Last colour per zone already turned into facts.
    pub emitted_zones: BTreeMap<u8, Hsbk>,
}

impl LifxDevice {
    fn new(mac: MacAddress) -> Self {
        Self {
            mac,
            endpoint: None,
            service: 0,
            service_port: 0,
            label: None,
            path: None,
            mounted: false,
            version: None,
            light: None,
            emitted_light: None,
            multizone: false,
            zone_count: 0,
            zones: BTreeMap::new(),
            emitted_zones: BTreeMap::new(),
        }
    }
}

/// The whole projection: devices, the paths they own and the sequence counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifxState {
    prefix: String,
    source_id: u32,
    transition_ms: u32,
    next_sequence: u8,
    devices: BTreeMap<MacAddress, LifxDevice>,
    device_paths: BTreeMap<String, MacAddress>,
    zone_paths: BTreeMap<String, (MacAddress, u8)>,
    allocated_paths: BTreeSet<String>,
    /// Lights the person entered, by the address they gave: the path each is listed at from
    /// the start, which the light that answers from that address takes.
    entered: BTreeMap<String, String>,
}

impl LifxState {
    /// Builds an empty projection owning `prefix`.
    ///
    /// `source_id` is the client identifier stamped into every frame and `transition_ms` the
    /// duration requested for colour and power changes.
    pub fn new(prefix: impl Into<String>, source_id: u32, transition_ms: u32) -> Self {
        let prefix = prefix.into();
        let prefix = prefix.trim_end_matches('/').to_string();
        Self {
            prefix,
            source_id,
            transition_ms,
            next_sequence: 1,
            devices: BTreeMap::new(),
            device_paths: BTreeMap::new(),
            zone_paths: BTreeMap::new(),
            allocated_paths: BTreeSet::new(),
            entered: BTreeMap::new(),
        }
    }

    /// Whether `path` is a light the person entered that has not answered yet.
    fn entered_unanswered(&self, path: &str) -> bool {
        self.entered.values().any(|entered| entered == path) && !self.device_paths.contains_key(path)
    }

    /// Returns the owned prefix every path is built under.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Returns the client identifier stamped into every frame.
    pub fn source_id(&self) -> u32 {
        self.source_id
    }

    /// Returns the transition duration requested for commands.
    pub fn transition_ms(&self) -> u32 {
        self.transition_ms
    }

    /// Last reported hue/saturation for `path`, falling back to `(0.0, 1.0)` when unknown.
    #[must_use]
    pub fn current_color_hs(&self, path: &str) -> (f64, f64) {
        let hsbk = self.target_for_path(path).and_then(|target| match target {
            LifxTarget::Device(mac) => self
                .devices
                .get(&mac)
                .and_then(|device| device.light.map(|light| light.hsbk)),
            LifxTarget::Zone(mac, index) => self
                .devices
                .get(&mac)
                .and_then(|device| device.zones.get(&index).copied()),
        });
        hsbk.map_or((0.0, 1.0), |value| {
            (raw_to_hue_degrees(value.hue), raw_to_unit(value.saturation))
        })
    }

    /// Returns every tracked device, ordered by address.
    pub fn devices(&self) -> &BTreeMap<MacAddress, LifxDevice> {
        &self.devices
    }

    /// Returns one tracked device.
    pub fn device(&self, mac: &MacAddress) -> Option<&LifxDevice> {
        self.devices.get(mac)
    }

    /// Returns the path allocated to one device.
    pub fn path_for(&self, mac: &MacAddress) -> Option<&str> {
        self.devices
            .get(mac)
            .and_then(|device| device.path.as_deref())
    }

    /// Returns every device path, ordered.
    pub fn device_paths(&self) -> &BTreeMap<String, MacAddress> {
        &self.device_paths
    }

    /// Returns every zone path, ordered.
    pub fn zone_paths(&self) -> &BTreeMap<String, (MacAddress, u8)> {
        &self.zone_paths
    }

    /// Returns every path ever allocated, ordered.
    pub fn allocated_paths(&self) -> &BTreeSet<String> {
        &self.allocated_paths
    }

    /// Resolves a Totem path to the device or zone it addresses.
    pub fn target_for_path(&self, path: &str) -> Option<LifxTarget> {
        if let Some(mac) = self.device_paths.get(path) {
            return Some(LifxTarget::Device(*mac));
        }
        self.zone_paths
            .get(path)
            .map(|(mac, index)| LifxTarget::Zone(*mac, *index))
    }

    /// Returns the sequence number the next datagram will carry.
    pub fn next_sequence(&self) -> u8 {
        self.next_sequence
    }
}

/// Stateful wrapper around [`reduce`] for callers that own one projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifxReducer {
    state: LifxState,
}

impl LifxReducer {
    /// Builds a reducer over a fresh projection.
    pub fn new(prefix: impl Into<String>, source_id: u32, transition_ms: u32) -> Self {
        Self {
            state: LifxState::new(prefix, source_id, transition_ms),
        }
    }

    /// Returns the current projection.
    pub fn state(&self) -> &LifxState {
        &self.state
    }

    /// Lists a light the person entered at `endpoint`, as `id` under the prefix, before it
    /// answers: it can be named, put in a room and used in a routine while it is off. The light
    /// that answers from that address takes this path; until then a command to it is refused
    /// as not answering. Returns the mount, or nothing when `id` is not a usable path segment or
    /// is taken.
    pub fn enter(&mut self, id: &str, endpoint: &LifxEndpoint) -> Vec<LifxEffect> {
        let segment = slugify_segment(id);
        if segment.is_empty() || segment != id {
            return Vec::new();
        }
        let path = format!("{}/{segment}", self.state.prefix);
        if self.state.allocated_paths.contains(&path) || self.state.allocated_paths.len() >= MAX_TOTAL_PATHS {
            return Vec::new();
        }
        self.state.allocated_paths.insert(path.clone());
        self.state.entered.insert(endpoint.host.clone(), path.clone());
        vec![LifxEffect::MountThing {
            path,
            schemas: device_schemas(),
        }]
    }

    /// Applies one input and returns the effects it produced.
    pub fn reduce(&mut self, input: LifxInput) -> Vec<LifxEffect> {
        let (next, effects) = reduce(&self.state, input);
        self.state = next;
        effects
    }
}

/// The pure step: `state` and `input` in, the next state and its effects out.
pub fn reduce(state: &LifxState, input: LifxInput) -> (LifxState, Vec<LifxEffect>) {
    let mut next = state.clone();
    let effects = apply(&mut next, input);
    (next, effects)
}

fn apply(state: &mut LifxState, input: LifxInput) -> Vec<LifxEffect> {
    match input {
        LifxInput::Discover { endpoints } => discover(state, endpoints),
        LifxInput::ServiceReply {
            mac,
            endpoint,
            service,
            port,
        } => service_reply(state, mac, endpoint, service, port),
        LifxInput::LabelReply { mac, label } => label_reply(state, mac, label),
        LifxInput::VersionReply {
            mac,
            vendor,
            product,
            version,
        } => version_reply(state, mac, vendor, product, version),
        LifxInput::StateReply { mac, state: light } => state_reply(state, mac, light),
        LifxInput::PowerReply { mac, level } => power_reply(state, mac, level),
        LifxInput::ZoneReply { mac, zone } => zone_reply(state, mac, zone),
        LifxInput::CommandReply {
            path,
            intent,
            observed,
        } => command_reply(state, &path, &intent, observed),
        LifxInput::CommandFailed {
            path,
            intent,
            reason,
        } => command_failed(&path, &intent, reason),
        LifxInput::SwitchRequest { path, on } => switch_request(state, &path, on),
        LifxInput::BrightnessRequest { path, level } => {
            plan_color_command(state, &path, CommandIntent::Brightness { level })
        }
        LifxInput::ColorRequest {
            path,
            hue,
            saturation,
        } => plan_color_command(state, &path, CommandIntent::Color { hue, saturation }),
        LifxInput::ColorTempRequest { path, kelvin } => {
            plan_color_command(state, &path, CommandIntent::ColorTemp { kelvin })
        }
        LifxInput::PollTick => poll_tick(state),
        LifxInput::Forget { path } => forget(state, &path),
    }
}

fn next_sequence(state: &mut LifxState) -> u8 {
    let sequence = state.next_sequence;
    state.next_sequence = state.next_sequence.wrapping_add(1);
    sequence
}

fn build_datagram(
    state: &mut LifxState,
    endpoint: &LifxEndpoint,
    target: TargetField,
    message_type: MessageType,
    payload: LifxPayload,
    expect: Option<MessageType>,
    command: Option<CommandTicket>,
) -> Option<LifxEffect> {
    let sequence = next_sequence(state);
    let header = if expect.is_some() {
        PacketHeader::request(state.source_id, target, sequence, message_type)
    } else {
        PacketHeader::query(state.source_id, target, sequence, message_type)
    };
    let bytes = encode_packet_vec(&header, &payload).ok()?;
    Some(LifxEffect::SendDatagram {
        endpoint: endpoint.clone(),
        target,
        sequence,
        bytes,
        expect,
        command,
    })
}

/// The refusal for a command to `path` that no light answers at: a light the person entered
/// that has not answered yet is not answering; anything else is not there.
fn missing(state: &LifxState, path: &str) -> Vec<LifxEffect> {
    if state.entered_unanswered(path) {
        return vec![LifxEffect::Rejected {
            code: CODE_UNREACHABLE.to_string(),
            message: format!("the LIFX light at '{path}' has not answered yet"),
        }];
    }
    not_found(path)
}

fn not_found(path: &str) -> Vec<LifxEffect> {
    vec![LifxEffect::Rejected {
        code: CODE_NOT_FOUND.to_string(),
        message: format!("no LIFX target is mounted at '{path}'"),
    }]
}

fn unreachable_target(path: &str) -> Vec<LifxEffect> {
    vec![LifxEffect::Rejected {
        code: CODE_UNREACHABLE.to_string(),
        message: format!("the LIFX target at '{path}' has no usable address"),
    }]
}

fn encode_failed(path: &str) -> Vec<LifxEffect> {
    vec![LifxEffect::Rejected {
        code: CODE_ENCODE.to_string(),
        message: format!("the LIFX command for '{path}' could not be encoded"),
    }]
}

fn device_schemas() -> Vec<LifxSchema> {
    vec![
        LifxSchema::Switch,
        LifxSchema::Brightness,
        LifxSchema::Color,
        LifxSchema::ColorTemp,
    ]
}

fn zone_schemas() -> Vec<LifxSchema> {
    vec![
        LifxSchema::Brightness,
        LifxSchema::Color,
        LifxSchema::ColorTemp,
    ]
}

/// Returns the facts a colour implies: brightness, colour and colour temperature.
pub fn hsbk_facts(hsbk: Hsbk) -> Vec<LifxFact> {
    let kelvin = u32::from(hsbk.kelvin);
    vec![
        LifxFact::Brightness(BrightnessState {
            level: raw_to_unit(hsbk.brightness),
        }),
        LifxFact::Color(ColorState {
            hue: raw_to_hue_degrees(hsbk.hue),
            saturation: raw_to_unit(hsbk.saturation),
        }),
        LifxFact::ColorTemp(ColorTempState {
            kelvin,
            mireds: Some(kelvin_to_mireds(kelvin)),
        }),
    ]
}

/// Returns every fact a whole-device light state implies.
pub fn light_facts(light: LightState) -> Vec<LifxFact> {
    let mut facts = vec![LifxFact::Switch(SwitchState {
        on: light.is_on(),
    })];
    facts.extend(hsbk_facts(light.hsbk));
    facts
}

/// Maps one decoded device frame onto the reducer input it means.
///
/// Returns `None` for a frame this adapter does not model, so the shell can drop it without
/// knowing anything about the protocol.
pub fn input_from_frame(
    mac: MacAddress,
    endpoint: &LifxEndpoint,
    payload: LifxPayload,
) -> Option<LifxInput> {
    match payload {
        LifxPayload::StateService { service, port } => Some(LifxInput::ServiceReply {
            mac,
            endpoint: endpoint.clone(),
            service,
            port,
        }),
        LifxPayload::StateLabel { label } => Some(LifxInput::LabelReply { mac, label }),
        LifxPayload::StateVersion {
            vendor,
            product,
            version,
        } => Some(LifxInput::VersionReply {
            mac,
            vendor,
            product,
            version,
        }),
        LifxPayload::State { hsbk, power, .. } => Some(LifxInput::StateReply {
            mac,
            state: LightState::new(hsbk, power),
        }),
        LifxPayload::StatePower { level } => Some(LifxInput::PowerReply { mac, level }),
        LifxPayload::StateZone { count, index, hsbk } => Some(LifxInput::ZoneReply {
            mac,
            zone: ZoneState { count, index, hsbk },
        }),
        LifxPayload::Empty
        | LifxPayload::SetColor { .. }
        | LifxPayload::SetPower { .. }
        | LifxPayload::GetColorZones { .. }
        | LifxPayload::SetColorZones { .. }
        | LifxPayload::Unknown => None,
    }
}

/// Maps a decoded payload onto the state a command reply carried.
///
/// Returns `None` for anything that is not a state report, so the shell can tell "the device
/// answered something else" from "the device answered with state".
pub fn observed_from_payload(payload: LifxPayload) -> Option<ObservedState> {
    match payload {
        LifxPayload::State { hsbk, power, .. } => {
            Some(ObservedState::Light(LightState::new(hsbk, power)))
        }
        LifxPayload::StatePower { level } => Some(ObservedState::Power(level)),
        LifxPayload::StateZone { count, index, hsbk } => {
            Some(ObservedState::Zone(ZoneState { count, index, hsbk }))
        }
        LifxPayload::Empty
        | LifxPayload::StateService { .. }
        | LifxPayload::StateLabel { .. }
        | LifxPayload::StateVersion { .. }
        | LifxPayload::SetColor { .. }
        | LifxPayload::SetPower { .. }
        | LifxPayload::GetColorZones { .. }
        | LifxPayload::SetColorZones { .. }
        | LifxPayload::Unknown => None,
    }
}

fn unique_path(state: &LifxState, base: &str) -> Option<String> {
    let candidate = format!("{}/{}", state.prefix, base);
    if !state.allocated_paths.contains(&candidate) {
        return Some(candidate);
    }
    for suffix in 2u32..=MAX_PATH_SUFFIX {
        let candidate = format!("{}/{}-{}", state.prefix, base, suffix);
        if !state.allocated_paths.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn mac_slug(mac: MacAddress) -> String {
    format!("{FALLBACK_SLUG}-{}", mac.to_hex())
}

fn ensure_device_path(state: &mut LifxState, mac: MacAddress, label: Option<&str>) -> Option<String> {
    if let Some(existing) = state.devices.get(&mac).and_then(|device| device.path.clone()) {
        return Some(existing);
    }
    if state.allocated_paths.len() >= MAX_TOTAL_PATHS {
        return None;
    }
    // A light the person entered by its address takes the path it was listed at from the start.
    let entered = state
        .devices
        .get(&mac)
        .and_then(|device| device.endpoint.as_ref())
        .and_then(|endpoint| state.entered.get(&endpoint.host))
        .filter(|path| !state.device_paths.contains_key(*path))
        .cloned();
    if let Some(path) = entered {
        state.device_paths.insert(path.clone(), mac);
        if let Some(device) = state.devices.get_mut(&mac) {
            device.path = Some(path.clone());
        }
        return Some(path);
    }
    let base = match label {
        Some(text) => slugify_segment(text),
        None => mac_slug(mac),
    };
    let path = unique_path(state, &base)?;
    state.allocated_paths.insert(path.clone());
    state.device_paths.insert(path.clone(), mac);
    if let Some(device) = state.devices.get_mut(&mac) {
        device.path = Some(path.clone());
    }
    Some(path)
}

fn emit_device_facts(state: &mut LifxState, mac: MacAddress) -> Vec<LifxEffect> {
    let Some(device) = state.devices.get_mut(&mac) else {
        return Vec::new();
    };
    if !device.mounted {
        return Vec::new();
    }
    let Some(path) = device.path.clone() else {
        return Vec::new();
    };
    let Some(light) = device.light else {
        return Vec::new();
    };
    if device.emitted_light == Some(light) {
        return Vec::new();
    }
    device.emitted_light = Some(light);
    light_facts(light)
        .into_iter()
        .map(|fact| LifxEffect::EmitFact {
            path: path.clone(),
            fact,
        })
        .collect()
}

fn probe_device(state: &mut LifxState, mac: MacAddress, endpoint: &LifxEndpoint) -> Vec<LifxEffect> {
    let target = TargetField::Mac(mac);
    let probes = [
        (
            MessageType::GetLabel,
            LifxPayload::Empty,
            Some(MessageType::StateLabel),
        ),
        (
            MessageType::GetVersion,
            LifxPayload::Empty,
            Some(MessageType::StateVersion),
        ),
        (
            MessageType::GetColor,
            LifxPayload::Empty,
            Some(MessageType::State),
        ),
        (
            MessageType::GetColorZones,
            LifxPayload::GetColorZones {
                start: 0,
                end: ZONE_PROBE_END,
            },
            Some(MessageType::StateZone),
        ),
    ];
    let mut effects = Vec::new();
    for (message_type, payload, expect) in probes {
        if let Some(effect) = build_datagram(
            state,
            endpoint,
            target,
            message_type,
            payload,
            expect,
            None,
        ) {
            effects.push(effect);
        }
    }
    effects
}

fn discover(state: &mut LifxState, endpoints: Vec<LifxEndpoint>) -> Vec<LifxEffect> {
    let mut effects = Vec::new();
    for endpoint in endpoints {
        if effects.len() >= MAX_DISCOVERY_PROBES {
            break;
        }
        if !endpoint.is_permitted_destination() {
            continue;
        }
        if let Some(effect) = build_datagram(
            state,
            &endpoint,
            TargetField::Broadcast,
            MessageType::GetService,
            LifxPayload::Empty,
            Some(MessageType::StateService),
            None,
        ) {
            effects.push(effect);
        }
    }
    effects
}

fn service_reply(
    state: &mut LifxState,
    mac: MacAddress,
    endpoint: LifxEndpoint,
    service: u8,
    port: u32,
) -> Vec<LifxEffect> {
    if !endpoint.is_local() {
        return Vec::new();
    }
    let is_new = !state.devices.contains_key(&mac);
    if is_new && state.devices.len() >= MAX_DEVICES {
        return Vec::new();
    }
    if is_new {
        state.devices.insert(mac, LifxDevice::new(mac));
    }
    let Some(device) = state.devices.get_mut(&mac) else {
        return Vec::new();
    };
    let endpoint_changed = device.endpoint.as_ref() != Some(&endpoint);
    device.endpoint = Some(endpoint.clone());
    device.service = service;
    device.service_port = port;
    if !is_new && !endpoint_changed {
        return Vec::new();
    }
    probe_device(state, mac, &endpoint)
}

fn label_reply(state: &mut LifxState, mac: MacAddress, label: Label) -> Vec<LifxEffect> {
    if !state.devices.contains_key(&mac) {
        return Vec::new();
    }
    let text = label.to_string_lossy().trim().to_string();
    if let Some(device) = state.devices.get_mut(&mac) {
        device.label = Some(text.clone());
    }
    let Some(path) = ensure_device_path(state, mac, Some(text.as_str())) else {
        return Vec::new();
    };
    let mut effects = Vec::new();
    let already_mounted = state
        .devices
        .get(&mac)
        .map(|device| device.mounted)
        .unwrap_or(false);
    if !already_mounted {
        if let Some(device) = state.devices.get_mut(&mac) {
            device.mounted = true;
        }
        effects.push(LifxEffect::MountThing {
            path,
            schemas: device_schemas(),
        });
    }
    effects.extend(emit_device_facts(state, mac));
    effects
}

fn version_reply(
    state: &mut LifxState,
    mac: MacAddress,
    vendor: u32,
    product: u32,
    version: u32,
) -> Vec<LifxEffect> {
    let Some(device) = state.devices.get_mut(&mac) else {
        return Vec::new();
    };
    device.version = Some(DeviceVersion {
        vendor,
        product,
        version,
    });
    Vec::new()
}

fn state_reply(state: &mut LifxState, mac: MacAddress, light: LightState) -> Vec<LifxEffect> {
    let Some(device) = state.devices.get_mut(&mac) else {
        return Vec::new();
    };
    device.light = Some(light);
    emit_device_facts(state, mac)
}

fn power_reply(state: &mut LifxState, mac: MacAddress, level: u16) -> Vec<LifxEffect> {
    let Some(device) = state.devices.get_mut(&mac) else {
        return Vec::new();
    };
    let hsbk = device.light.map(|light| light.hsbk).unwrap_or(Hsbk::DEFAULT);
    device.light = Some(LightState::new(hsbk, level));
    emit_device_facts(state, mac)
}

fn zone_reply(state: &mut LifxState, mac: MacAddress, zone: ZoneState) -> Vec<LifxEffect> {
    if usize::from(zone.index) >= MAX_ZONES_PER_DEVICE {
        return Vec::new();
    }
    if !state.devices.contains_key(&mac) {
        return Vec::new();
    }
    let Some(device_path) = state
        .devices
        .get(&mac)
        .and_then(|device| device.path.clone())
    else {
        return Vec::new();
    };
    let zone_path = format!("{device_path}/{ZONES_SEGMENT}/{}", zone.index);

    let mut effects = Vec::new();
    if !state.allocated_paths.contains(&zone_path) {
        if state.allocated_paths.len() >= MAX_TOTAL_PATHS {
            return Vec::new();
        }
        state.allocated_paths.insert(zone_path.clone());
        state.zone_paths.insert(zone_path.clone(), (mac, zone.index));
        effects.push(LifxEffect::MountThing {
            path: zone_path.clone(),
            schemas: zone_schemas(),
        });
    }

    let Some(device) = state.devices.get_mut(&mac) else {
        return effects;
    };
    device.multizone = true;
    device.zone_count = zone.count;
    device.zones.insert(zone.index, zone.hsbk);
    if device.emitted_zones.get(&zone.index) == Some(&zone.hsbk) {
        return effects;
    }
    device.emitted_zones.insert(zone.index, zone.hsbk);
    for fact in hsbk_facts(zone.hsbk) {
        effects.push(LifxEffect::EmitFact {
            path: zone_path.clone(),
            fact,
        });
    }
    effects
}

fn confirm_fact(state: &LifxState, target: LifxTarget, intent: &CommandIntent) -> Option<LifxFact> {
    let device = state.devices.get(&target.mac())?;
    let hsbk = match target {
        LifxTarget::Device(_) => device.light.map(|light| light.hsbk),
        LifxTarget::Zone(_, index) => device.zones.get(&index).copied(),
    };
    match intent {
        CommandIntent::Switch { .. } => device.light.map(|light| {
            LifxFact::Switch(SwitchState {
                on: light.is_on(),
            })
        }),
        CommandIntent::Brightness { .. } => hsbk.map(|value| {
            LifxFact::Brightness(BrightnessState {
                level: raw_to_unit(value.brightness),
            })
        }),
        CommandIntent::Color { .. } => hsbk.map(|value| LifxFact::Color(ColorState {
            hue: raw_to_hue_degrees(value.hue),
            saturation: raw_to_unit(value.saturation),
        })),
        CommandIntent::ColorTemp { .. } => hsbk.map(|value| {
            let kelvin = u32::from(value.kelvin);
            LifxFact::ColorTemp(ColorTempState {
                kelvin,
                mireds: Some(kelvin_to_mireds(kelvin)),
            })
        }),
    }
}

fn command_reply(
    state: &mut LifxState,
    path: &str,
    intent: &CommandIntent,
    observed: ObservedState,
) -> Vec<LifxEffect> {
    let Some(target) = state.target_for_path(path) else {
        return missing(state, path);
    };

    let mut effects = Vec::new();
    match (target, observed) {
        (LifxTarget::Device(mac), ObservedState::Light(light)) => {
            effects.extend(state_reply(state, mac, light));
        }
        (LifxTarget::Device(mac), ObservedState::Power(level)) => {
            effects.extend(power_reply(state, mac, level));
        }
        (LifxTarget::Device(mac), ObservedState::Zone(zone)) => {
            effects.extend(zone_reply(state, mac, zone));
        }
        (LifxTarget::Zone(mac, index), ObservedState::Zone(zone)) => {
            effects.extend(zone_reply(
                state,
                mac,
                ZoneState {
                    count: zone.count,
                    index,
                    hsbk: zone.hsbk,
                },
            ));
        }
        (LifxTarget::Zone(mac, index), ObservedState::Light(light)) => {
            effects.extend(zone_reply(
                state,
                mac,
                ZoneState {
                    count: 0,
                    index,
                    hsbk: light.hsbk,
                },
            ));
        }
        (LifxTarget::Zone(_, _), ObservedState::Power(_)) => {
            // Power is device-wide: a power reply says nothing about this zone's colour, so the
            // zone projection is left exactly as it was and the command is confirmed from it.
        }
    }

    match confirm_fact(state, target, intent) {
        Some(fact) => effects.push(LifxEffect::Confirmed { fact }),
        None => effects.push(LifxEffect::Rejected {
            code: CODE_UNSUPPORTED.to_string(),
            message: format!("the LIFX target at '{path}' reported no state to confirm"),
        }),
    }
    effects
}

fn command_failed(path: &str, _intent: &CommandIntent, reason: CommandFailure) -> Vec<LifxEffect> {
    vec![LifxEffect::Rejected {
        code: reason.code().to_string(),
        message: format!("LIFX command for '{path}' failed: {}", reason.message()),
    }]
}

fn apply_intent(base: Hsbk, intent: &CommandIntent) -> Hsbk {
    match intent {
        CommandIntent::Switch { .. } => base,
        CommandIntent::Brightness { level } => Hsbk {
            brightness: unit_to_raw(*level),
            ..base
        },
        CommandIntent::Color { hue, saturation } => Hsbk {
            hue: hue_degrees_to_raw(*hue),
            saturation: unit_to_raw(*saturation),
            ..base
        },
        CommandIntent::ColorTemp { kelvin } => Hsbk {
            kelvin: clamp_kelvin(*kelvin),
            ..base
        },
    }
}

fn switch_request(state: &mut LifxState, path: &str, on: bool) -> Vec<LifxEffect> {
    let Some(target) = state.target_for_path(path) else {
        return missing(state, path);
    };
    if target.zone_index().is_some() {
        return vec![LifxEffect::Rejected {
            code: CODE_UNSUPPORTED.to_string(),
            message: format!("'{path}' is a LIFX zone and does not accept switch@1"),
        }];
    }
    let mac = target.mac();
    let Some(endpoint) = state
        .devices
        .get(&mac)
        .and_then(|device| device.endpoint.clone())
    else {
        return unreachable_target(path);
    };
    let payload = LifxPayload::SetPower {
        level: if on { POWER_ON } else { POWER_OFF },
        duration_ms: state.transition_ms,
    };
    let ticket = CommandTicket {
        path: path.to_string(),
        intent: CommandIntent::Switch { on },
    };
    match build_datagram(
        state,
        &endpoint,
        TargetField::Mac(mac),
        MessageType::SetPower,
        payload,
        Some(MessageType::StatePower),
        Some(ticket),
    ) {
        Some(effect) => vec![effect],
        None => encode_failed(path),
    }
}

fn plan_color_command(state: &mut LifxState, path: &str, intent: CommandIntent) -> Vec<LifxEffect> {
    let Some(target) = state.target_for_path(path) else {
        return missing(state, path);
    };
    let mac = target.mac();
    let Some(device) = state.devices.get(&mac) else {
        return not_found(path);
    };
    let Some(endpoint) = device.endpoint.clone() else {
        return unreachable_target(path);
    };
    let base = match target {
        LifxTarget::Device(_) => device.light.map(|light| light.hsbk).unwrap_or(Hsbk::DEFAULT),
        LifxTarget::Zone(_, index) => device.zones.get(&index).copied().unwrap_or(Hsbk::DEFAULT),
    };
    let hsbk = apply_intent(base, &intent);
    let duration_ms = state.transition_ms;
    let (message_type, payload, expect) = match target {
        LifxTarget::Device(_) => (
            MessageType::SetColor,
            LifxPayload::SetColor {
                reserved: 0,
                hsbk,
                duration_ms,
            },
            Some(MessageType::State),
        ),
        LifxTarget::Zone(_, index) => (
            MessageType::SetColorZones,
            LifxPayload::SetColorZones {
                start: index,
                end: index,
                hsbk,
                duration_ms,
                apply: ZONE_APPLY_IMMEDIATE,
            },
            Some(MessageType::StateZone),
        ),
    };
    let ticket = CommandTicket {
        path: path.to_string(),
        intent,
    };
    match build_datagram(
        state,
        &endpoint,
        TargetField::Mac(mac),
        message_type,
        payload,
        expect,
        Some(ticket),
    ) {
        Some(effect) => vec![effect],
        None => encode_failed(path),
    }
}

fn poll_tick(state: &mut LifxState) -> Vec<LifxEffect> {
    let targets: Vec<(MacAddress, LifxEndpoint, bool)> = state
        .devices
        .values()
        .filter_map(|device| {
            device
                .endpoint
                .clone()
                .map(|endpoint| (device.mac, endpoint, device.multizone))
        })
        .collect();

    let mut effects = Vec::new();
    for (mac, endpoint, multizone) in targets {
        if effects.len() >= MAX_POLL_PROBES {
            break;
        }
        let target = TargetField::Mac(mac);
        if let Some(effect) = build_datagram(
            state,
            &endpoint,
            target,
            MessageType::GetColor,
            LifxPayload::Empty,
            Some(MessageType::State),
            None,
        ) {
            effects.push(effect);
        }
        if multizone {
            if let Some(effect) = build_datagram(
                state,
                &endpoint,
                target,
                MessageType::GetColorZones,
                LifxPayload::GetColorZones {
                    start: 0,
                    end: ZONE_PROBE_END,
                },
                Some(MessageType::StateZone),
                None,
            ) {
                effects.push(effect);
            }
        }
    }
    effects
}

fn forget(state: &mut LifxState, path: &str) -> Vec<LifxEffect> {
    // Paths are never freed, only un-mounted: a device that comes back keeps the identity it was
    // first given, and a device that renames itself cannot make the bookkeeping grow.
    if let Some(mac) = state.device_paths.get(path).copied() {
        if let Some(device) = state.devices.get_mut(&mac) {
            device.mounted = false;
            device.emitted_light = None;
        }
    }
    if let Some((mac, index)) = state.zone_paths.get(path).copied() {
        if let Some(device) = state.devices.get_mut(&mac) {
            device.emitted_zones.remove(&index);
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: MacAddress = MacAddress::new([0xd0, 0x73, 0xd5, 0x00, 0x00, 0x01]);
    const ENDPOINT: &str = "192.168.7.42";

    fn endpoint() -> LifxEndpoint {
        LifxEndpoint::new(ENDPOINT, 56700)
    }

    fn reducer() -> LifxReducer {
        LifxReducer::new("/lifx", 0x544F_544D, DEFAULT_TRANSITION_MS)
    }

    fn discovered() -> LifxReducer {
        let mut reducer = reducer();
        let effects = reducer.reduce(LifxInput::ServiceReply {
            mac: MAC,
            endpoint: endpoint(),
            service: 1,
            port: 56700,
        });
        assert_eq!(effects.len(), 4, "four probes follow a service reply");
        reducer
    }

    fn mounted() -> LifxReducer {
        let mut reducer = discovered();
        let effects = reducer.reduce(LifxInput::LabelReply {
            mac: MAC,
            label: Label::from_text("Kitchen Lamp"),
        });
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, LifxEffect::MountThing { .. })),
            "a label reply mounts the device"
        );
        reducer
    }

    fn with_light() -> LifxReducer {
        let mut reducer = mounted();
        reducer.reduce(LifxInput::StateReply {
            mac: MAC,
            state: LightState::new(Hsbk::new(32_768, 65_535, 32_768, 3_500), POWER_ON),
        });
        reducer
    }

    fn send_datagram(effect: &LifxEffect) -> (&LifxEndpoint, &[u8], Option<&CommandTicket>) {
        match effect {
            LifxEffect::SendDatagram {
                endpoint,
                bytes,
                command,
                ..
            } => (endpoint, bytes.as_slice(), command.as_ref()),
            other => panic!("expected a datagram, got {other:?}"),
        }
    }

    #[test]
    fn hsbk_conversions_round_trip_within_one_step() {
        for degrees in [0.0, 1.0, 90.0, 180.0, 270.0, 359.9] {
            let raw = hue_degrees_to_raw(degrees);
            let back = raw_to_hue_degrees(raw);
            assert!((back - degrees).abs() <= 0.01, "{degrees} -> {back}");
        }
        for value in [0.0, 0.25, 0.5, 0.75, 1.0] {
            let raw = unit_to_raw(value);
            let back = raw_to_unit(raw);
            assert!((back - value).abs() <= 0.0001, "{value} -> {back}");
        }
    }

    #[test]
    fn hsbk_conversions_clamp_and_wrap_hostile_input() {
        assert_eq!(unit_to_raw(f64::NAN), 0);
        assert_eq!(unit_to_raw(f64::INFINITY), 0);
        assert_eq!(unit_to_raw(-5.0), 0);
        assert_eq!(unit_to_raw(7.0), 65_535);
        assert_eq!(hue_degrees_to_raw(f64::NAN), 0);
        assert_eq!(hue_degrees_to_raw(360.0), 0, "360 degrees wraps to 0");
        assert_eq!(hue_degrees_to_raw(720.0), 0);
        assert_eq!(hue_degrees_to_raw(-90.0), 49_151, "-90 wraps to 270");
        assert_eq!(clamp_kelvin(0), KELVIN_MIN);
        assert_eq!(clamp_kelvin(1_000_000), KELVIN_MAX);
        assert_eq!(clamp_kelvin(2_700), 2_700);
        assert_eq!(kelvin_to_mireds(0), 0);
        assert_eq!(kelvin_to_mireds(2_500), 400);
    }

    #[test]
    fn slugify_keeps_only_safe_characters() {
        assert_eq!(slugify_segment("Kitchen Lamp"), "kitchen-lamp");
        assert_eq!(slugify_segment("  Desk/Light #2  "), "desk-light-2");
        assert_eq!(slugify_segment("../../etc/passwd"), "etc-passwd");
        assert_eq!(slugify_segment(".."), FALLBACK_SLUG);
        assert_eq!(slugify_segment(""), FALLBACK_SLUG);
        assert_eq!(slugify_segment("💡"), FALLBACK_SLUG);
        assert!(slugify_segment("Ünïcödé").len() <= MAX_SLUG_CHARS);
        assert!(slugify_segment(&"x".repeat(500)).len() <= MAX_SLUG_CHARS);
    }

    #[test]
    fn endpoint_locality_is_decided_purely() {
        assert!(LifxEndpoint::new("192.168.7.42", 56700).is_local());
        assert!(LifxEndpoint::new("10.0.0.1", 56700).is_local());
        assert!(LifxEndpoint::new("172.16.4.4", 56700).is_local());
        assert!(LifxEndpoint::new("169.254.9.9", 56700).is_local());
        assert!(LifxEndpoint::new("127.0.0.1", 56700).is_local());
        assert!(LifxEndpoint::new("::1", 56700).is_local());

        assert!(!LifxEndpoint::new("8.8.8.8", 56700).is_local());
        assert!(!LifxEndpoint::new("172.32.0.1", 56700).is_local());
        assert!(!LifxEndpoint::new("192.169.0.1", 56700).is_local());
        assert!(!LifxEndpoint::new("192.168.7.42", 0).is_local());
        assert!(!LifxEndpoint::new("192.168.7.42:56700", 56700).is_local());
        assert!(!LifxEndpoint::new("not-an-address", 56700).is_local());
        assert!(!LifxEndpoint::new("010.0.0.1", 56700).is_local());

        // Broadcast is not a device, but it is a permitted discovery destination.
        let broadcast = LifxEndpoint::new("255.255.255.255", 56700);
        assert!(!broadcast.is_local());
        assert!(broadcast.is_permitted_destination());
        assert!(!LifxEndpoint::new("8.8.8.8", 56700).is_permitted_destination());
    }

    #[test]
    fn discovery_encodes_a_tagged_broadcast_get_service() {
        let mut reducer = reducer();
        let effects = reducer.reduce(LifxInput::Discover {
            endpoints: vec![
                LifxEndpoint::new("255.255.255.255", 56700),
                LifxEndpoint::new("8.8.8.8", 56700),
            ],
        });
        assert_eq!(effects.len(), 1, "a public destination is never probed");
        let (endpoint, bytes, command) = send_datagram(&effects[0]);
        assert_eq!(endpoint.key(), "255.255.255.255:56700");
        assert!(command.is_none());
        let decoded = crate::packet::decode_packet(bytes).expect("probe decodes");
        assert_eq!(decoded.header.message_type, MessageType::GetService);
        assert!(decoded.header.target.is_broadcast());
        assert_eq!(decoded.header.protocol, crate::packet::lan_protocol_field(true));
    }

    #[test]
    fn service_reply_from_a_public_address_is_ignored() {
        let mut reducer = reducer();
        let effects = reducer.reduce(LifxInput::ServiceReply {
            mac: MAC,
            endpoint: LifxEndpoint::new("8.8.8.8", 56700),
            service: 1,
            port: 56700,
        });
        assert!(effects.is_empty());
        assert!(reducer.state().devices().is_empty());
    }

    #[test]
    fn service_reply_probes_label_version_color_and_zones() {
        let reducer = discovered();
        let device = reducer.state().device(&MAC).expect("device tracked");
        assert_eq!(device.endpoint, Some(endpoint()));
        assert_eq!(device.service, 1);
        assert_eq!(device.service_port, 56700);
    }

    #[test]
    fn label_reply_mounts_under_the_owned_prefix() {
        let reducer = mounted();
        let path = reducer.state().path_for(&MAC).expect("path allocated");
        assert_eq!(path, "/lifx/kitchen-lamp");
        let device = reducer.state().device(&MAC).expect("device tracked");
        assert_eq!(device.label.as_deref(), Some("Kitchen Lamp"));
        assert!(device.mounted);
    }

    #[test]
    fn state_reply_emits_all_four_facts_once() {
        let mut reducer = mounted();
        let effects = reducer.reduce(LifxInput::StateReply {
            mac: MAC,
            state: LightState::new(Hsbk::new(32_768, 65_535, 32_768, 3_500), POWER_ON),
        });
        let facts: Vec<&LifxFact> = effects
            .iter()
            .filter_map(|effect| match effect {
                LifxEffect::EmitFact { fact, .. } => Some(fact),
                _ => None,
            })
            .collect();
        assert_eq!(facts.len(), 4);
        assert!(matches!(facts[0], LifxFact::Switch(SwitchState { on: true })));
        assert!(matches!(facts[1], LifxFact::Brightness(_)));
        assert!(matches!(facts[2], LifxFact::Color(_)));
        assert!(matches!(facts[3], LifxFact::ColorTemp(_)));

        let repeat = reducer.reduce(LifxInput::StateReply {
            mac: MAC,
            state: LightState::new(Hsbk::new(32_768, 65_535, 32_768, 3_500), POWER_ON),
        });
        assert!(repeat.is_empty(), "an unchanged state emits nothing");
    }

    #[test]
    fn power_reply_keeps_the_last_known_colour() {
        let mut reducer = with_light();
        let effects = reducer.reduce(LifxInput::PowerReply {
            mac: MAC,
            level: POWER_OFF,
        });
        let switch = effects
            .iter()
            .find_map(|effect| match effect {
                LifxEffect::EmitFact {
                    fact: LifxFact::Switch(state),
                    ..
                } => Some(state.clone()),
                _ => None,
            })
            .expect("a switch fact");
        assert!(!switch.on);
        let device = reducer.state().device(&MAC).expect("device tracked");
        let light = device.light.expect("light state kept");
        assert_eq!(light.hsbk, Hsbk::new(32_768, 65_535, 32_768, 3_500));
    }

    #[test]
    fn switch_request_encodes_set_power_with_a_ticket() {
        let mut reducer = with_light();
        let effects = reducer.reduce(LifxInput::SwitchRequest {
            path: "/lifx/kitchen-lamp".to_string(),
            on: false,
        });
        assert_eq!(effects.len(), 1);
        let (endpoint, bytes, command) = send_datagram(&effects[0]);
        assert_eq!(endpoint.key(), "192.168.7.42:56700");
        let ticket = command.expect("a command ticket");
        assert_eq!(ticket.path, "/lifx/kitchen-lamp");
        assert_eq!(ticket.intent, CommandIntent::Switch { on: false });

        let decoded = crate::packet::decode_packet(bytes).expect("decodes");
        assert_eq!(decoded.header.message_type, MessageType::SetPower);
        assert_eq!(decoded.header.target.mac(), Some(MAC));
        assert_eq!(
            decoded.payload,
            LifxPayload::SetPower {
                level: POWER_OFF,
                duration_ms: DEFAULT_TRANSITION_MS
            }
        );
    }

    #[test]
    fn colour_requests_patch_only_the_requested_component() {
        let mut reducer = with_light();
        let effects = reducer.reduce(LifxInput::BrightnessRequest {
            path: "/lifx/kitchen-lamp".to_string(),
            level: 1.0,
        });
        let (_, bytes, _) = send_datagram(&effects[0]);
        let decoded = crate::packet::decode_packet(bytes).expect("decodes");
        match decoded.payload {
            LifxPayload::SetColor { hsbk, .. } => {
                assert_eq!(hsbk.brightness, 65_535);
                assert_eq!(hsbk.hue, 32_768, "hue is untouched");
                assert_eq!(hsbk.kelvin, 3_500, "kelvin is untouched");
            }
            other => panic!("expected SetColor, got {other:?}"),
        }

        let effects = reducer.reduce(LifxInput::ColorTempRequest {
            path: "/lifx/kitchen-lamp".to_string(),
            kelvin: 99_999,
        });
        let (_, bytes, _) = send_datagram(&effects[0]);
        let decoded = crate::packet::decode_packet(bytes).expect("decodes");
        match decoded.payload {
            LifxPayload::SetColor { hsbk, .. } => assert_eq!(hsbk.kelvin, KELVIN_MAX),
            other => panic!("expected SetColor, got {other:?}"),
        }
    }

    #[test]
    fn requests_for_unknown_paths_are_rejected_without_a_datagram() {
        let mut reducer = with_light();
        for input in [
            LifxInput::SwitchRequest {
                path: "/lifx/nope".to_string(),
                on: true,
            },
            LifxInput::BrightnessRequest {
                path: "/lifx/nope".to_string(),
                level: 0.5,
            },
            LifxInput::ColorRequest {
                path: "/lifx/nope".to_string(),
                hue: 10.0,
                saturation: 0.5,
            },
            LifxInput::ColorTempRequest {
                path: "/lifx/nope".to_string(),
                kelvin: 3_000,
            },
        ] {
            let effects = reducer.reduce(input);
            assert_eq!(effects.len(), 1);
            match &effects[0] {
                LifxEffect::Rejected { code, .. } => assert_eq!(code, CODE_NOT_FOUND),
                other => panic!("expected a rejection, got {other:?}"),
            }
        }
    }

    #[test]
    fn command_reply_confirms_from_the_observed_state() {
        let mut reducer = with_light();
        let effects = reducer.reduce(LifxInput::CommandReply {
            path: "/lifx/kitchen-lamp".to_string(),
            intent: CommandIntent::Switch { on: false },
            observed: ObservedState::Power(POWER_OFF),
        });
        let confirmed = effects
            .iter()
            .find_map(|effect| match effect {
                LifxEffect::Confirmed { fact } => Some(fact.clone()),
                _ => None,
            })
            .expect("a confirmation");
        assert_eq!(confirmed, LifxFact::Switch(SwitchState { on: false }));
    }

    #[test]
    fn command_failure_becomes_a_rejection_and_changes_nothing() {
        let mut reducer = with_light();
        let before = reducer.state().clone();
        let effects = reducer.reduce(LifxInput::CommandFailed {
            path: "/lifx/kitchen-lamp".to_string(),
            intent: CommandIntent::Brightness { level: 0.5 },
            reason: CommandFailure::Timeout,
        });
        assert_eq!(effects.len(), 1);
        match &effects[0] {
            LifxEffect::Rejected { code, .. } => assert_eq!(code, CODE_TIMEOUT),
            other => panic!("expected a rejection, got {other:?}"),
        }
        assert_eq!(reducer.state(), &before);
    }

    #[test]
    fn zone_replies_mount_one_thing_per_zone_and_reject_switch() {
        let mut reducer = with_light();
        let effects = reducer.reduce(LifxInput::ZoneReply {
            mac: MAC,
            zone: ZoneState {
                count: 2,
                index: 1,
                hsbk: Hsbk::new(0, 0, 65_535, 2_700),
            },
        });
        assert!(effects
            .iter()
            .any(|effect| matches!(effect, LifxEffect::MountThing { path, .. } if path == "/lifx/kitchen-lamp/zones/1")));
        assert_eq!(
            effects
                .iter()
                .filter(|effect| matches!(effect, LifxEffect::EmitFact { .. }))
                .count(),
            3,
            "a zone publishes brightness, colour and colour temperature"
        );

        let effects = reducer.reduce(LifxInput::SwitchRequest {
            path: "/lifx/kitchen-lamp/zones/1".to_string(),
            on: true,
        });
        match &effects[0] {
            LifxEffect::Rejected { code, .. } => assert_eq!(code, CODE_UNSUPPORTED),
            other => panic!("expected a rejection, got {other:?}"),
        }

        let effects = reducer.reduce(LifxInput::ColorRequest {
            path: "/lifx/kitchen-lamp/zones/1".to_string(),
            hue: 120.0,
            saturation: 1.0,
        });
        let (_, bytes, _) = send_datagram(&effects[0]);
        let decoded = crate::packet::decode_packet(bytes).expect("decodes");
        assert_eq!(decoded.header.message_type, MessageType::SetColorZones);
        match decoded.payload {
            LifxPayload::SetColorZones {
                start,
                end,
                apply,
                hsbk,
                ..
            } => {
                assert_eq!((start, end, apply), (1, 1, ZONE_APPLY_IMMEDIATE));
                assert_eq!(hsbk.kelvin, 2_700, "the zone's own colour is the base");
            }
            other => panic!("expected SetColorZones, got {other:?}"),
        }
    }

    #[test]
    fn out_of_range_zone_indices_are_ignored() {
        let mut reducer = with_light();
        let effects = reducer.reduce(LifxInput::ZoneReply {
            mac: MAC,
            zone: ZoneState {
                count: 200,
                index: 200,
                hsbk: Hsbk::DEFAULT,
            },
        });
        assert!(effects.is_empty());
        assert!(reducer.state().zone_paths().is_empty());
    }

    #[test]
    fn poll_tick_refreshes_every_known_device() {
        let mut reducer = with_light();
        let effects = reducer.reduce(LifxInput::PollTick);
        assert_eq!(effects.len(), 1, "a single-zone device is polled once");
        let (_, bytes, command) = send_datagram(&effects[0]);
        assert!(command.is_none());
        let decoded = crate::packet::decode_packet(bytes).expect("decodes");
        assert_eq!(decoded.header.message_type, MessageType::GetColor);

        reducer.reduce(LifxInput::ZoneReply {
            mac: MAC,
            zone: ZoneState {
                count: 1,
                index: 0,
                hsbk: Hsbk::DEFAULT,
            },
        });
        let effects = reducer.reduce(LifxInput::PollTick);
        assert_eq!(effects.len(), 2, "a multizone device is also asked for zones");
    }

    #[test]
    fn duplicate_labels_get_distinct_paths() {
        let mut reducer = reducer();
        let second = MacAddress::new([0xd0, 0x73, 0xd5, 0x00, 0x00, 0x02]);
        for mac in [MAC, second] {
            reducer.reduce(LifxInput::ServiceReply {
                mac,
                endpoint: endpoint(),
                service: 1,
                port: 56700,
            });
            reducer.reduce(LifxInput::LabelReply {
                mac,
                label: Label::from_text("Lamp"),
            });
        }
        assert_eq!(reducer.state().path_for(&MAC), Some("/lifx/lamp"));
        assert_eq!(reducer.state().path_for(&second), Some("/lifx/lamp-2"));
    }

    #[test]
    fn device_count_is_capped() {
        let mut reducer = reducer();
        for index in 0u8..=255 {
            let mac = MacAddress::new([0xd0, 0x73, 0xd5, 0x00, 0x00, index]);
            reducer.reduce(LifxInput::ServiceReply {
                mac,
                endpoint: endpoint(),
                service: 1,
                port: 56700,
            });
        }
        assert_eq!(reducer.state().devices().len(), MAX_DEVICES);
        let overflow = MacAddress::new([0xd0, 0x73, 0xd5, 0xff, 0xff, 0xff]);
        let effects = reducer.reduce(LifxInput::ServiceReply {
            mac: overflow,
            endpoint: endpoint(),
            service: 1,
            port: 56700,
        });
        assert!(effects.is_empty());
        assert!(reducer.state().device(&overflow).is_none());
    }

    #[test]
    fn forget_unmounts_without_freeing_the_path() {
        let mut reducer = with_light();
        let effects = reducer.reduce(LifxInput::Forget {
            path: "/lifx/kitchen-lamp".to_string(),
        });
        assert!(effects.is_empty());
        let device = reducer.state().device(&MAC).expect("device tracked");
        assert!(!device.mounted);
        assert_eq!(device.path.as_deref(), Some("/lifx/kitchen-lamp"));
        assert!(reducer.state().allocated_paths().contains("/lifx/kitchen-lamp"));

        let effects = reducer.reduce(LifxInput::LabelReply {
            mac: MAC,
            label: Label::from_text("Kitchen Lamp"),
        });
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, LifxEffect::MountThing { .. })),
            "the device is mounted again on the same path"
        );
        assert_eq!(reducer.state().path_for(&MAC), Some("/lifx/kitchen-lamp"));
    }

    #[test]
    fn sequence_numbers_advance_deterministically_and_wrap() {
        let mut reducer = reducer();
        let first = reducer.reduce(LifxInput::Discover {
            endpoints: vec![LifxEndpoint::new("255.255.255.255", 56700)],
        });
        let second = reducer.reduce(LifxInput::Discover {
            endpoints: vec![LifxEndpoint::new("255.255.255.255", 56700)],
        });
        let sequence_of = |effect: &LifxEffect| match effect {
            LifxEffect::SendDatagram { sequence, .. } => *sequence,
            other => panic!("expected a datagram, got {other:?}"),
        };
        assert_eq!(sequence_of(&first[0]), 1);
        assert_eq!(sequence_of(&second[0]), 2);

        for _ in 0..300 {
            reducer.reduce(LifxInput::Discover {
                endpoints: vec![LifxEndpoint::new("255.255.255.255", 56700)],
            });
        }
        // 302 datagrams from a counter that starts at 1 and wraps at 256.
        assert_eq!(reducer.state().next_sequence(), 47);
    }

    #[test]
    fn replaying_the_same_inputs_yields_the_same_effects() {
        let inputs = || {
            vec![
                LifxInput::ServiceReply {
                    mac: MAC,
                    endpoint: endpoint(),
                    service: 1,
                    port: 56700,
                },
                LifxInput::LabelReply {
                    mac: MAC,
                    label: Label::from_text("Kitchen Lamp"),
                },
                LifxInput::StateReply {
                    mac: MAC,
                    state: LightState::new(Hsbk::new(1, 2, 3, 4), POWER_ON),
                },
                LifxInput::SwitchRequest {
                    path: "/lifx/kitchen-lamp".to_string(),
                    on: false,
                },
                LifxInput::ZoneReply {
                    mac: MAC,
                    zone: ZoneState {
                        count: 4,
                        index: 2,
                        hsbk: Hsbk::new(9, 9, 9, 9),
                    },
                },
                LifxInput::PollTick,
            ]
        };

        let mut left = reducer();
        let mut right = reducer();
        let mut left_effects = Vec::new();
        let mut right_effects = Vec::new();
        for input in inputs() {
            left_effects.push(left.reduce(input.clone()));
            right_effects.push(right.reduce(input));
        }
        assert_eq!(left_effects, right_effects);
        assert_eq!(left.state(), right.state());
    }

    #[test]
    fn reduce_is_a_pure_function_of_its_arguments() {
        let reducer = with_light();
        let state = reducer.state().clone();
        let input = LifxInput::BrightnessRequest {
            path: "/lifx/kitchen-lamp".to_string(),
            level: 0.5,
        };
        let (next_a, effects_a) = reduce(&state, input.clone());
        let (next_b, effects_b) = reduce(&state, input);
        assert_eq!(effects_a, effects_b);
        assert_eq!(next_a, next_b);
        assert_eq!(reducer.state(), &state, "the caller's state is untouched");
    }

    #[test]
    fn frames_map_onto_the_inputs_they_mean() {
        let endpoint = endpoint();
        assert_eq!(
            input_from_frame(
                MAC,
                &endpoint,
                LifxPayload::StateService {
                    service: 1,
                    port: 56700
                }
            ),
            Some(LifxInput::ServiceReply {
                mac: MAC,
                endpoint: endpoint.clone(),
                service: 1,
                port: 56700
            })
        );
        assert_eq!(
            input_from_frame(
                MAC,
                &endpoint,
                LifxPayload::StatePower {
                    level: POWER_OFF
                }
            ),
            Some(LifxInput::PowerReply {
                mac: MAC,
                level: POWER_OFF
            })
        );
        assert_eq!(
            input_from_frame(
                MAC,
                &endpoint,
                LifxPayload::StateZone {
                    count: 8,
                    index: 3,
                    hsbk: Hsbk::DEFAULT
                }
            ),
            Some(LifxInput::ZoneReply {
                mac: MAC,
                zone: ZoneState {
                    count: 8,
                    index: 3,
                    hsbk: Hsbk::DEFAULT
                }
            })
        );

        for unmodelled in [
            LifxPayload::Empty,
            LifxPayload::Unknown,
            LifxPayload::SetPower {
                level: POWER_ON,
                duration_ms: 0,
            },
            LifxPayload::GetColorZones { start: 0, end: 1 },
        ] {
            assert_eq!(input_from_frame(MAC, &endpoint, unmodelled), None);
        }
    }

    #[test]
    fn only_state_reports_count_as_observed_state() {
        assert_eq!(
            observed_from_payload(LifxPayload::StatePower { level: POWER_ON }),
            Some(ObservedState::Power(POWER_ON))
        );
        assert_eq!(
            observed_from_payload(LifxPayload::State {
                hsbk: Hsbk::DEFAULT,
                power: POWER_ON,
                label: None
            }),
            Some(ObservedState::Light(LightState::new(Hsbk::DEFAULT, POWER_ON)))
        );
        assert_eq!(
            observed_from_payload(LifxPayload::Empty),
            None,
            "a request echo is not an observation"
        );
        assert_eq!(observed_from_payload(LifxPayload::Unknown), None);
    }
}
