//! Pure functional core of the local solar and smart-meter adapter.
//!
//! Everything in this module is a total, deterministic function of its arguments:
//!
//! ```text
//!   poll:    (state)                -> [WireRequest]      what to fetch next
//!   reduce:  (state, input)         -> (state, [SolarEffect])
//! ```
//!
//! There is no socket, no clock, no credential, no task, no lock and no randomness here. The
//! shell in `crate::adapter` owns every effect: it opens connections, sends the requests this
//! module describes, mounts Things, emits Facts and logs diagnostics. A recorded exchange
//! therefore replays to exactly the same effects, which is what the tests assert.
//!
//! # Three local dialects, one set of surfaces
//!
//! | Dialect | Transport | Authentication |
//! | --- | --- | --- |
//! | [`SolarDialect::Envoy`] | local HTTP(S) JSON | bearer token from the vault, optional pinned local CA |
//! | [`SolarDialect::SunSpec`] | Modbus TCP, function code `0x03` | none |
//! | [`SolarDialect::Dsmr`] | a P1 telegram over a serial-to-TCP bridge | none |
//!
//! The dialects differ only below this module: [`crate::envoy`], [`crate::modbus`] plus
//! [`crate::sunspec`] and [`crate::dsmr`] each turn bytes into readings, and every reading is
//! reduced here to the same [`ChannelSnapshot`] values. Nothing above this module can tell an
//! Enphase gateway from a SolarEdge inverter.
//!
//! # Surfaces
//!
//! One Thing per [`SolarChannel`], each emitting the schemas it may emit:
//!
//! | Channel | Key | Schemas | Role |
//! | --- | --- | --- | --- |
//! | [`SolarChannel::Production`] | `production` | `power@1`, `energy@1` | `solar` |
//! | [`SolarChannel::Consumption`] | `consumption` | `power@1`, `energy@1` | none |
//! | [`SolarChannel::GridImport`] | `grid-import` | `power@1`, `energy@1` | `grid_import` |
//! | [`SolarChannel::GridExport`] | `grid-export` | `power@1`, `energy@1` | `grid_export` |
//! | [`SolarChannel::GridNet`] | `grid-net` | `power@1`, `energy@1` | `grid_net` (signed) |
//! | [`SolarChannel::Battery`] | `battery` | `power@1`, `battery@1` | `battery_net` (signed) |
//!
//! `power@1` and `energy@1` use the payload shape `totem-adapter-energy` already defines, and the
//! `role` spellings are exactly its [`EnergyRole`](../../totem_adapter_energy/enum.EnergyRole.html)
//! vocabulary, so a meter mounted by this adapter can be bound to an energy role by path glob and
//! integrated without any translation layer. A channel with no counterpart in that vocabulary —
//! site consumption — carries no `role` and is bound by path instead.
//!
//! `battery@1` is the one shared definition every battery reports: `level` in percent, the
//! same number in `percent`, plus `watts` and `charging` when battery power is known.
//!
//! # Security boundary
//!
//! No device-supplied string ever becomes a [`ThingKey`], a schema tag or a request target. Keys
//! are built from the fixed channel names above, schema tags are compile-time constants, and the
//! two HTTP paths are literals. Every request target is therefore chosen by this crate, never by
//! the device.
//!
//! Values are filtered the same way: a reading that is not finite, is negative for an unsigned
//! role, or exceeds its plausibility bound is dropped rather than published, and every
//! device-supplied string that reaches a diagnostic is stripped of control characters and
//! truncated.
//!
//! # Timestamps
//!
//! No payload carries a timestamp. A pure codec must not read a clock, and a device-supplied
//! timestamp is untrusted input that would let a hostile or misconfigured meter backdate or
//! postdate the bus; the bus stamps its own events.
//!
//! # Merging
//!
//! A poll cycle delivers several replies — two HTTP documents, or one register block per SunSpec
//! model — and each contributes a subset of the channels. Values therefore merge field by field:
//! a reply that reports a point overwrites it, and a reply that does not mention a point leaves
//! the previous value alone. [`SolarInput::Reset`] is the one way to drop everything, and it
//! unmounts every Thing this adapter owns.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{json, Value};
use totem_adapter_sdk::pure::{AlgebraError, SchemaTag, ThingKey};

use crate::dsmr::{self, DsmrError};
use crate::envoy::{self, EnvoyError, EnvoyMeterKind};
use crate::modbus::MAX_READ_REGISTERS;
use crate::net_policy;
use crate::sanitize::sanitize_text;
use crate::sunspec::{self, ModelRef, SunSpecError};

/// Schema tag of an instantaneous power reading (`{"watts": <number>, "role"?: <string>}`).
pub const POWER_SCHEMA_TAG: &str = "power@1";

/// Schema tag of a cumulative energy reading (`{"kwh": <number>, "cumulative": true, "role"?: <string>}`).
pub const ENERGY_SCHEMA_TAG: &str = "energy@1";

/// Schema tag of a home-battery state of charge (`{"level": 0.0..=100.0, …}`, in percent).
pub const BATTERY_SCHEMA_TAG: &str = "battery@1";

/// Schema tags this adapter classifies as safety-critical.
///
/// A host must register every one of these at `SafetyClass::Critical`; see
/// [`is_critical_schema_tag`]. This adapter projects none of them today — a meter only reads —
/// and the guard exists so a future surface cannot be mounted as standard by accident.
pub const CRITICAL_SCHEMA_TAGS: &[&str] = &["cover@1", "lock@1", "valve@1", "alarm@1"];

/// Largest absolute power reading this adapter publishes, in watts.
///
/// Matches `totem-adapter-energy`'s own ceiling, so a reading this adapter emits is never
/// rejected downstream for being implausible.
pub const MAX_POWER_WATTS: f64 = 10_000_000.0;

/// Largest energy counter this adapter publishes, in kilowatt-hours.
///
/// Matches `totem-adapter-energy`'s hard ceiling.
pub const MAX_ENERGY_KWH: f64 = 1_000_000_000_000.0;

/// Most Modbus exchanges one SunSpec discovery scan may cost.
pub const MAX_SCAN_EXCHANGES: usize = 40;

/// Returns `true` for a schema tag that must be registered as `SafetyClass::Critical`.
#[must_use]
pub fn is_critical_schema_tag(tag: &str) -> bool {
    CRITICAL_SCHEMA_TAGS.contains(&tag)
}

/// The energy role a channel plays, using `totem-adapter-energy`'s vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SolarRole {
    /// Photovoltaic generation.
    Solar,
    /// Energy taken from the grid.
    GridImport,
    /// Energy delivered to the grid.
    GridExport,
    /// Signed grid power: `> 0` import, `< 0` export.
    GridNet,
    /// Signed battery power: `> 0` charge, `< 0` discharge.
    BatteryNet,
}

impl SolarRole {
    /// The stable snake-case spelling used on the bus.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Solar => "solar",
            Self::GridImport => "grid_import",
            Self::GridExport => "grid_export",
            Self::GridNet => "grid_net",
            Self::BatteryNet => "battery_net",
        }
    }

    /// Returns `true` for a role whose readings may be negative.
    #[must_use]
    pub fn is_signed(self) -> bool {
        matches!(self, Self::GridNet | Self::BatteryNet)
    }
}

/// One addressable metering surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SolarChannel {
    /// Photovoltaic generation.
    Production,
    /// Site load.
    Consumption,
    /// Energy taken from the grid.
    GridImport,
    /// Energy delivered to the grid.
    GridExport,
    /// Signed grid power.
    GridNet,
    /// Home battery.
    Battery,
}

impl SolarChannel {
    /// Every channel, in a stable order.
    pub const ALL: [SolarChannel; 6] = [
        SolarChannel::Production,
        SolarChannel::Consumption,
        SolarChannel::GridImport,
        SolarChannel::GridExport,
        SolarChannel::GridNet,
        SolarChannel::Battery,
    ];

    /// The key segment this channel owns.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Consumption => "consumption",
            Self::GridImport => "grid-import",
            Self::GridExport => "grid-export",
            Self::GridNet => "grid-net",
            Self::Battery => "battery",
        }
    }

    /// Parses a key segment back into a channel.
    #[must_use]
    pub fn parse(segment: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|channel| channel.as_str() == segment)
    }

    /// The energy role this channel's `power@1` and `energy@1` payloads declare.
    ///
    /// `None` for site consumption, which has no counterpart in `totem-adapter-energy`'s role
    /// vocabulary and is bound by path instead.
    #[must_use]
    pub fn role(self) -> Option<SolarRole> {
        match self {
            Self::Production => Some(SolarRole::Solar),
            Self::Consumption => None,
            Self::GridImport => Some(SolarRole::GridImport),
            Self::GridExport => Some(SolarRole::GridExport),
            Self::GridNet => Some(SolarRole::GridNet),
            Self::Battery => Some(SolarRole::BatteryNet),
        }
    }

    /// Every schema tag this channel may emit.
    #[must_use]
    pub fn emitted_tags(self) -> Vec<&'static str> {
        match self {
            Self::Battery => vec![POWER_SCHEMA_TAG, BATTERY_SCHEMA_TAG],
            _ => vec![POWER_SCHEMA_TAG, ENERGY_SCHEMA_TAG],
        }
    }
}

/// Builds the key of a channel thing.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] can never fire for a compile-time channel name; the signature is
/// uniform with the rest of the algebra rather than a panic.
pub fn channel_key(channel: SolarChannel) -> Result<ThingKey, AlgebraError> {
    ThingKey::new(channel.as_str())
}

/// Parses a channel key back into a channel.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for anything that is not exactly one known channel segment.
pub fn parse_channel_key(key: &ThingKey) -> Result<SolarChannel, AlgebraError> {
    let invalid = |reason: &str| AlgebraError::InvalidKey {
        key: key.as_str().to_string(),
        reason: reason.to_string(),
    };
    let segments = key.segments();
    if segments.len() != 1 {
        return Err(invalid("a channel key is exactly one segment"));
    }
    SolarChannel::parse(segments[0]).ok_or_else(|| invalid("segment is not a known channel"))
}

/// Which local protocol a device speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SolarDialect {
    /// Enphase Envoy / IQ Gateway local HTTP(S) JSON.
    Envoy,
    /// SunSpec over Modbus TCP.
    SunSpec,
    /// DSMR P1 telegrams over a serial-to-TCP bridge.
    Dsmr,
}

impl SolarDialect {
    /// Stable lowercase name, used in adapter names and diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Envoy => "envoy",
            Self::SunSpec => "sunspec",
            Self::Dsmr => "dsmr",
        }
    }

    /// The port this dialect normally uses.
    #[must_use]
    pub fn default_port(self) -> u16 {
        match self {
            Self::Envoy => net_policy::DEFAULT_ENVOY_HTTPS_PORT,
            Self::SunSpec => net_policy::DEFAULT_MODBUS_PORT,
            Self::Dsmr => net_policy::DEFAULT_DSMR_PORT,
        }
    }
}

/// How a SunSpec meter's signed real power should be read.
///
/// SunSpec defines meter real power as positive when the meter imports from the grid, *unless* the
/// meter is wired as a production or consumption meter. This is configuration, not something a
/// register can reveal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MeterRole {
    /// A meter at the grid connection point: positive real power is import.
    #[default]
    Grid,
    /// A meter on the production circuit: real power is generation.
    Production,
    /// A meter on the site load circuit: real power is consumption.
    Consumption,
}

impl MeterRole {
    /// Stable lowercase name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Grid => "grid",
            Self::Production => "production",
            Self::Consumption => "consumption",
        }
    }
}

/// Why a wire request is being sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestPurpose {
    /// Read `/production.json`.
    EnvoyProduction,
    /// Read `/ivp/meters/readings`.
    EnvoyMeters,
    /// Read the two-register `SunS` signature at the base address.
    SunSpecSignature,
    /// Read one two-register model header while walking the chain.
    SunSpecModelHeader,
    /// Read one model's data block.
    SunSpecModelData {
        /// The model whose data block is being read.
        model_id: u16,
    },
    /// Read the next telegram from an open P1 stream.
    DsmrTelegram,
}

impl RequestPurpose {
    /// A stable machine-readable code, used in diagnostics.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::EnvoyProduction => "envoy_production",
            Self::EnvoyMeters => "envoy_meters",
            Self::SunSpecSignature => "sunspec_signature",
            Self::SunSpecModelHeader => "sunspec_model_header",
            Self::SunSpecModelData { .. } => "sunspec_model_data",
            Self::DsmrTelegram => "dsmr_telegram",
        }
    }
}

/// One request the shell must perform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireRequest {
    /// An HTTP `GET` against a fixed local path.
    HttpGet {
        /// Why the request is being sent.
        purpose: RequestPurpose,
        /// The path, always one of this crate's literals.
        path: &'static str,
    },
    /// A Modbus TCP Read Holding Registers request.
    ModbusRead {
        /// Why the request is being sent.
        purpose: RequestPurpose,
        /// The transaction id to put in the MBAP header and expect back.
        transaction_id: u16,
        /// The addressed unit.
        unit_id: u8,
        /// First register to read.
        start: u16,
        /// How many registers to read.
        quantity: u16,
    },
    /// Read the next complete telegram from an already-open stream.
    DsmrTelegram {
        /// Why the request is being sent.
        purpose: RequestPurpose,
    },
}

impl WireRequest {
    /// Why this request is being sent.
    #[must_use]
    pub fn purpose(&self) -> RequestPurpose {
        match self {
            Self::HttpGet { purpose, .. }
            | Self::ModbusRead { purpose, .. }
            | Self::DsmrTelegram { purpose } => *purpose,
        }
    }
}

/// Everything the codec remembers about one channel.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ChannelSnapshot {
    /// Instantaneous power in watts.
    pub power_w: Option<f64>,
    /// Cumulative energy in kilowatt-hours.
    pub energy_kwh: Option<f64>,
    /// Battery state of charge in `0.0..=1.0`.
    pub level: Option<f64>,
}

impl ChannelSnapshot {
    /// Returns `true` when this snapshot carries no point at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.power_w.is_none() && self.energy_kwh.is_none() && self.level.is_none()
    }
}

/// Device identity strings, sanitized for display only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceIdentity {
    /// Manufacturer name.
    pub manufacturer: Option<String>,
    /// Model name.
    pub model: Option<String>,
    /// Firmware or specification version.
    pub version: Option<String>,
    /// Serial number or equipment identifier.
    pub serial: Option<String>,
}

/// Progress through a SunSpec model-chain scan.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SunSpecScan {
    /// Address of the next model header to read.
    pub cursor: u16,
    /// Whether the `SunS` signature has been confirmed at the base address.
    pub signature_checked: bool,
    /// Whether the chain has been walked to its end.
    pub done: bool,
    /// Headers read so far.
    pub steps: usize,
    /// Models found, in chain order.
    pub models: Vec<ModelRef>,
}

/// Everything the codec remembers between inputs.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SolarState {
    /// Known channels and their latest values.
    pub channels: BTreeMap<SolarChannel, ChannelSnapshot>,
    /// Whether at least one poll has been folded in.
    pub polled: bool,
    /// The transaction id the next SunSpec request should use.
    pub next_transaction_id: u16,
    /// Progress through the SunSpec model chain.
    pub scan: SunSpecScan,
    /// Device identity, once a device has told us.
    pub identity: Option<DeviceIdentity>,
    /// Whether the last answer was not one the type entered gives (a web page where an Envoy
    /// was entered, a unit without the SunSpec signature, bytes that are not a meter telegram).
    pub answered_otherwise: bool,
}

/// One input the shell hands to the codec.
#[derive(Debug, Clone, PartialEq)]
pub enum SolarInput {
    /// A `/production.json` body arrived.
    EnvoyProduction {
        /// The response body.
        body: Vec<u8>,
    },
    /// An `/ivp/meters/readings` body arrived.
    EnvoyMeters {
        /// The response body.
        body: Vec<u8>,
    },
    /// A Modbus Read Holding Registers reply arrived.
    SunSpecRegisters {
        /// Which request this answers.
        purpose: RequestPurpose,
        /// The transaction id the request carried.
        transaction_id: u16,
        /// The first register the request asked for.
        start: u16,
        /// The registers, in wire order.
        registers: Vec<u16>,
    },
    /// A complete DSMR telegram arrived.
    DsmrTelegram {
        /// The telegram, from `/` through the four CRC characters.
        bytes: Vec<u8>,
    },
    /// The transport could not complete a request.
    TransportFailed {
        /// Which request failed.
        purpose: RequestPurpose,
        /// A sanitized description of the failure.
        message: String,
    },
    /// Drop everything and unmount every thing this adapter owns.
    Reset,
}

/// One effect the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub enum SolarEffect {
    /// Mount a thing at this key.
    MountThing {
        /// The key, relative to the adapter's owned prefix.
        key: ThingKey,
        /// Schemas the thing emits.
        emitted: Vec<SchemaTag>,
    },
    /// Emit a Fact on an already mounted thing.
    EmitFact {
        /// The key.
        key: ThingKey,
        /// The schema of the payload.
        schema: SchemaTag,
        /// The payload.
        payload: Value,
    },
    /// The codec no longer owns this key.
    RemoveThing {
        /// The key.
        key: ThingKey,
    },
    /// Report something the operator should know about.
    Diagnostic {
        /// A stable machine-readable code.
        code: &'static str,
        /// A sanitized human-readable message.
        message: String,
    },
}

/// The pure codec: dialect policy and the reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolarCodec {
    dialect: SolarDialect,
    sunspec_base: u16,
    unit_id: u8,
    meter_role: MeterRole,
}

impl SolarCodec {
    /// Creates a codec for one dialect with that dialect's defaults.
    #[must_use]
    pub fn new(dialect: SolarDialect) -> Self {
        Self {
            dialect,
            sunspec_base: DEFAULT_SUNSPEC_BASE,
            unit_id: DEFAULT_MODBUS_UNIT_ID,
            meter_role: MeterRole::default(),
        }
    }

    /// A codec for an Enphase Envoy / IQ Gateway.
    #[must_use]
    pub fn envoy() -> Self {
        Self::new(SolarDialect::Envoy)
    }

    /// A codec for a SunSpec Modbus TCP device.
    #[must_use]
    pub fn sunspec() -> Self {
        Self::new(SolarDialect::SunSpec)
    }

    /// A codec for a DSMR P1 meter behind a serial-to-TCP bridge.
    #[must_use]
    pub fn dsmr() -> Self {
        Self::new(SolarDialect::Dsmr)
    }

    /// Overrides the SunSpec base register address.
    ///
    /// The standard permits 40000, 40001, 0, 1 and 50000; the default is 40000.
    #[must_use]
    pub fn with_sunspec_base(mut self, base: u16) -> Self {
        self.sunspec_base = base;
        self
    }

    /// Overrides the Modbus unit id.
    #[must_use]
    pub fn with_unit_id(mut self, unit_id: u8) -> Self {
        self.unit_id = unit_id;
        self
    }

    /// Declares how a SunSpec meter's signed real power should be read.
    #[must_use]
    pub fn with_meter_role(mut self, role: MeterRole) -> Self {
        self.meter_role = role;
        self
    }

    /// The dialect this codec speaks.
    #[must_use]
    pub fn dialect(&self) -> SolarDialect {
        self.dialect
    }

    /// The SunSpec base register address.
    #[must_use]
    pub fn sunspec_base(&self) -> u16 {
        self.sunspec_base
    }

    /// The Modbus unit id.
    #[must_use]
    pub fn unit_id(&self) -> u8 {
        self.unit_id
    }

    /// The configured SunSpec meter role.
    #[must_use]
    pub fn meter_role(&self) -> MeterRole {
        self.meter_role
    }

    /// Returns `true` while a SunSpec model-chain scan is still in progress.
    ///
    /// The chain is walked one header per exchange because the next header's address depends on
    /// the length the previous one declared, so the shell loops on this until it turns `false` or
    /// [`MAX_SCAN_EXCHANGES`] is reached.
    #[must_use]
    pub fn wants_scan(&self, state: &SolarState) -> bool {
        self.dialect == SolarDialect::SunSpec && !state.scan.done
    }

    /// The requests one poll cycle should perform.
    ///
    /// For a SunSpec device this is a single request while the chain is still being walked and
    /// one request per interesting model once it is not.
    #[must_use]
    pub fn poll_requests(&self, state: &SolarState) -> Vec<WireRequest> {
        match self.dialect {
            SolarDialect::Envoy => vec![
                WireRequest::HttpGet {
                    purpose: RequestPurpose::EnvoyProduction,
                    path: envoy::PRODUCTION_PATH,
                },
                WireRequest::HttpGet {
                    purpose: RequestPurpose::EnvoyMeters,
                    path: envoy::METERS_PATH,
                },
            ],
            SolarDialect::Dsmr => vec![WireRequest::DsmrTelegram {
                purpose: RequestPurpose::DsmrTelegram,
            }],
            SolarDialect::SunSpec => self.sunspec_requests(state),
        }
    }

    fn sunspec_requests(&self, state: &SolarState) -> Vec<WireRequest> {
        if !state.scan.signature_checked {
            return vec![WireRequest::ModbusRead {
                purpose: RequestPurpose::SunSpecSignature,
                transaction_id: state.next_transaction_id,
                unit_id: self.unit_id,
                start: self.sunspec_base,
                quantity: 2,
            }];
        }
        if !state.scan.done {
            return vec![WireRequest::ModbusRead {
                purpose: RequestPurpose::SunSpecModelHeader,
                transaction_id: state.next_transaction_id,
                unit_id: self.unit_id,
                start: state.scan.cursor,
                quantity: 2,
            }];
        }

        state
            .scan
            .models
            .iter()
            .filter(|model| wants_model_data(model))
            .map(|model| WireRequest::ModbusRead {
                purpose: RequestPurpose::SunSpecModelData {
                    model_id: model.model_id,
                },
                transaction_id: state.next_transaction_id,
                unit_id: self.unit_id,
                start: model.data_address,
                quantity: model.length,
            })
            .collect()
    }

    /// The device the person entered, mounted before it answers so it is listed at once: the
    /// reading every device of its type has (what an inverter or gateway produces, what a meter
    /// takes from the grid). Its other readings follow when it answers.
    #[must_use]
    pub fn entered_mounts(&self) -> Vec<SolarEffect> {
        let channel = match self.dialect {
            SolarDialect::Envoy | SolarDialect::SunSpec => SolarChannel::Production,
            SolarDialect::Dsmr => SolarChannel::GridImport,
        };
        channel_key(channel)
            .map(|key| SolarEffect::MountThing { key, emitted: tags(channel.emitted_tags()) })
            .into_iter()
            .collect()
    }

    /// What the device answered as, in one sentence starting with "It", when its answer is not
    /// one the type it was entered as gives.
    #[must_use]
    pub fn answered_otherwise(&self, state: &SolarState) -> Option<String> {
        let entered = match self.dialect {
            SolarDialect::Envoy => "an Enphase Envoy",
            SolarDialect::SunSpec => "a SunSpec inverter",
            SolarDialect::Dsmr => "a smart meter reader",
        };
        state.answered_otherwise.then(|| {
            format!("It answered, but not as {entered}: check its type in the integration's settings")
        })
    }

    /// Folds one input into the next state and the effects it implies.
    #[must_use]
    pub fn reduce(&self, state: &SolarState, input: SolarInput) -> (SolarState, Vec<SolarEffect>) {
        let (mut next, effects) = self.fold(state, input);
        let unlike = effects.iter().any(|effect| {
            matches!(
                effect,
                SolarEffect::Diagnostic {
                    code: "envoy_production_unusable"
                        | "sunspec_signature_missing"
                        | "dsmr_telegram_unusable",
                    ..
                }
            )
        });
        if unlike {
            next.answered_otherwise = true;
        } else if effects.iter().any(|effect| matches!(effect, SolarEffect::EmitFact { .. })) {
            next.answered_otherwise = false;
        }
        (next, effects)
    }

    fn fold(&self, state: &SolarState, input: SolarInput) -> (SolarState, Vec<SolarEffect>) {
        let mut next = state.clone();
        match input {
            SolarInput::EnvoyProduction { body } => {
                next.polled = true;
                let effects = self.fold_envoy_production(state, &mut next, &body);
                (next, effects)
            }
            SolarInput::EnvoyMeters { body } => {
                next.polled = true;
                let effects = self.fold_envoy_meters(state, &mut next, &body);
                (next, effects)
            }
            SolarInput::SunSpecRegisters {
                purpose,
                transaction_id,
                start,
                registers,
            } => {
                next.polled = true;
                next.next_transaction_id = transaction_id.wrapping_add(1);
                let effects = self.fold_sunspec(state, &mut next, purpose, start, &registers);
                (next, effects)
            }
            SolarInput::DsmrTelegram { bytes } => {
                next.polled = true;
                let effects = self.fold_dsmr(state, &mut next, &bytes);
                (next, effects)
            }
            SolarInput::TransportFailed { purpose, message } => (
                next,
                vec![diagnostic(transport_failure_code(purpose), message)],
            ),
            SolarInput::Reset => {
                let mut effects = Vec::new();
                for channel in state.channels.keys().copied() {
                    if let Ok(key) = channel_key(channel) {
                        effects.push(SolarEffect::RemoveThing { key });
                    }
                }
                next = SolarState::default();
                (next, effects)
            }
        }
    }

    fn fold_envoy_production(
        &self,
        previous: &SolarState,
        next: &mut SolarState,
        body: &[u8],
    ) -> Vec<SolarEffect> {
        let reading = match envoy::parse_production(body) {
            Ok(reading) => reading,
            Err(err) => return vec![envoy_diagnostic("envoy_production_unusable", &err)],
        };

        let mut incoming = Incoming::default();
        incoming.power(
            SolarChannel::Production,
            reading.production_w,
            SolarChannel::Production.role(),
        );
        incoming.energy(
            SolarChannel::Production,
            reading.production_wh.map(|wh| wh / 1_000.0),
        );
        incoming.power(
            SolarChannel::Consumption,
            reading.consumption_w,
            SolarChannel::Consumption.role(),
        );
        incoming.energy(
            SolarChannel::Consumption,
            reading.consumption_wh.map(|wh| wh / 1_000.0),
        );
        incoming.power(
            SolarChannel::GridNet,
            reading.net_consumption_w,
            SolarChannel::GridNet.role(),
        );
        incoming.energy(
            SolarChannel::GridNet,
            reading.net_consumption_wh.map(|wh| wh / 1_000.0),
        );
        incoming.power(
            SolarChannel::Battery,
            reading.storage_w,
            SolarChannel::Battery.role(),
        );
        incoming.level(
            SolarChannel::Battery,
            reading.storage_soc_percent.map(|percent| percent / 100.0),
        );

        commit(previous, next, incoming)
    }

    fn fold_envoy_meters(
        &self,
        previous: &SolarState,
        next: &mut SolarState,
        body: &[u8],
    ) -> Vec<SolarEffect> {
        let meters = match envoy::parse_meters(body) {
            Ok(meters) => meters,
            Err(err) => return vec![envoy_diagnostic("envoy_meters_unusable", &err)],
        };

        let mut incoming = Incoming::default();
        for meter in &meters {
            match meter.kind {
                EnvoyMeterKind::Net => {
                    let net = meter.active_power_w;
                    incoming.power(SolarChannel::GridNet, net, SolarChannel::GridNet.role());
                    if let Some(watts) = net {
                        incoming.power(
                            SolarChannel::GridImport,
                            Some(watts.max(0.0)),
                            SolarChannel::GridImport.role(),
                        );
                        incoming.power(
                            SolarChannel::GridExport,
                            Some((-watts).max(0.0)),
                            SolarChannel::GridExport.role(),
                        );
                    }
                    incoming.energy(
                        SolarChannel::GridImport,
                        meter.energy_imported_wh.map(|wh| wh / 1_000.0),
                    );
                    incoming.energy(
                        SolarChannel::GridExport,
                        meter.energy_exported_wh.map(|wh| wh / 1_000.0),
                    );
                }
                EnvoyMeterKind::Production => {
                    incoming.power(
                        SolarChannel::Production,
                        meter.active_power_w,
                        SolarChannel::Production.role(),
                    );
                    incoming.energy(
                        SolarChannel::Production,
                        meter.energy_exported_wh.map(|wh| wh / 1_000.0),
                    );
                }
                EnvoyMeterKind::Consumption => {
                    incoming.power(
                        SolarChannel::Consumption,
                        meter.active_power_w,
                        SolarChannel::Consumption.role(),
                    );
                    incoming.energy(
                        SolarChannel::Consumption,
                        meter.energy_imported_wh.map(|wh| wh / 1_000.0),
                    );
                }
                EnvoyMeterKind::Unknown => {}
            }
        }

        commit(previous, next, incoming)
    }

    fn fold_sunspec(
        &self,
        previous: &SolarState,
        next: &mut SolarState,
        purpose: RequestPurpose,
        start: u16,
        registers: &[u16],
    ) -> Vec<SolarEffect> {
        match purpose {
            RequestPurpose::SunSpecSignature => {
                if start != self.sunspec_base {
                    return vec![diagnostic(
                        "sunspec_reply_mismatch",
                        format!(
                            "a signature reply arrived for address {start}, not the configured base {}",
                            self.sunspec_base
                        ),
                    )];
                }
                if sunspec::is_sunspec_signature(registers) {
                    next.scan.signature_checked = true;
                    match self.sunspec_base.checked_add(2) {
                        Some(cursor) => {
                            next.scan.cursor = cursor;
                            Vec::new()
                        }
                        None => {
                            next.scan.done = true;
                            vec![diagnostic(
                                "sunspec_address_overflow",
                                "the configured base address leaves no room for a model chain"
                                    .to_string(),
                            )]
                        }
                    }
                } else {
                    // Not latched: a wrong unit id or a transient read must not disable the
                    // adapter for the rest of the process lifetime.
                    vec![diagnostic(
                        "sunspec_signature_missing",
                        format!(
                            "no SunS signature at base address {}: this unit may not speak SunSpec",
                            self.sunspec_base
                        ),
                    )]
                }
            }
            RequestPurpose::SunSpecModelHeader => {
                if start != previous.scan.cursor {
                    return vec![diagnostic(
                        "sunspec_reply_mismatch",
                        format!(
                            "a model-header reply arrived for address {start}, not the expected {}",
                            previous.scan.cursor
                        ),
                    )];
                }
                self.fold_model_header(next, registers)
            }
            RequestPurpose::SunSpecModelData { model_id } => {
                let Some(model) = previous
                    .scan
                    .models
                    .iter()
                    .find(|model| model.model_id == model_id)
                    .copied()
                else {
                    return vec![diagnostic(
                        "sunspec_unknown_model",
                        format!(
                            "a data reply arrived for model {model_id}, which was never walked"
                        ),
                    )];
                };
                if start != model.data_address {
                    return vec![diagnostic(
                        "sunspec_reply_mismatch",
                        format!(
                            "a data reply for model {model_id} arrived for address {start}, not {}",
                            model.data_address
                        ),
                    )];
                }
                if registers.len() != usize::from(model.length) {
                    return vec![diagnostic(
                        "sunspec_block_length_mismatch",
                        format!(
                            "model {model_id} declared {} registers but {} arrived",
                            model.length,
                            registers.len()
                        ),
                    )];
                }
                self.fold_model_data(previous, next, model_id, registers)
            }
            other => vec![diagnostic(
                "unexpected_sunspec_purpose",
                format!("{} is not a SunSpec request", other.code()),
            )],
        }
    }

    fn fold_model_header(&self, next: &mut SolarState, registers: &[u16]) -> Vec<SolarEffect> {
        let mut effects = Vec::new();
        let header = match sunspec::parse_model_header(registers) {
            Ok(header) => header,
            Err(err) => {
                next.scan.done = true;
                effects.push(sunspec_diagnostic("sunspec_header_unusable", &err));
                return effects;
            }
        };

        if sunspec::is_end_model(header.model_id) {
            next.scan.done = true;
            return effects;
        }

        next.scan.steps += 1;
        if next.scan.steps > sunspec::MAX_MODEL_CHAIN {
            next.scan.done = true;
            effects.push(diagnostic(
                "sunspec_chain_too_long",
                format!(
                    "the model chain is longer than {} blocks; stopping the scan",
                    sunspec::MAX_MODEL_CHAIN
                ),
            ));
            return effects;
        }

        let model = match sunspec::model_ref(next.scan.cursor, header) {
            Ok(model) => model,
            Err(err) => {
                next.scan.done = true;
                effects.push(sunspec_diagnostic("sunspec_model_unusable", &err));
                return effects;
            }
        };

        match sunspec::next_header_address(&model) {
            Ok(cursor) => next.scan.cursor = cursor,
            Err(err) => {
                next.scan.done = true;
                effects.push(sunspec_diagnostic("sunspec_model_unusable", &err));
                return effects;
            }
        }

        if sunspec::is_float_model(model.model_id) {
            effects.push(diagnostic(
                "sunspec_float_model_unsupported",
                format!(
                    "model {} uses the float encoding, which this adapter does not decode",
                    model.model_id
                ),
            ));
        } else if model.length > MAX_READ_REGISTERS {
            effects.push(diagnostic(
                "sunspec_model_too_long",
                format!(
                    "model {} declares {} registers, more than one read may carry",
                    model.model_id, model.length
                ),
            ));
        }

        next.scan.models.push(model);
        effects
    }

    fn fold_model_data(
        &self,
        previous: &SolarState,
        next: &mut SolarState,
        model_id: u16,
        registers: &[u16],
    ) -> Vec<SolarEffect> {
        if model_id == sunspec::MODEL_COMMON {
            return match sunspec::decode_common(registers) {
                Ok(identity) => {
                    next.identity = Some(DeviceIdentity {
                        manufacturer: identity.manufacturer,
                        model: identity.model,
                        version: identity.version,
                        serial: identity.serial,
                    });
                    Vec::new()
                }
                Err(err) => vec![sunspec_diagnostic("sunspec_common_unusable", &err)],
            };
        }

        let mut incoming = Incoming::default();
        if sunspec::is_inverter_model(model_id) {
            let reading = match sunspec::decode_inverter(registers) {
                Ok(reading) => reading,
                Err(err) => return vec![sunspec_diagnostic("sunspec_inverter_unusable", &err)],
            };
            incoming.power(
                SolarChannel::Production,
                reading.ac_power_w,
                SolarChannel::Production.role(),
            );
            incoming.energy(
                SolarChannel::Production,
                reading.ac_energy_wh.map(|wh| wh / 1_000.0),
            );
        } else if sunspec::is_meter_model(model_id) {
            let reading = match sunspec::decode_meter(registers) {
                Ok(reading) => reading,
                Err(err) => return vec![sunspec_diagnostic("sunspec_meter_unusable", &err)],
            };
            self.apply_meter(&mut incoming, reading);
        } else {
            return Vec::new();
        }

        commit(previous, next, incoming)
    }

    fn apply_meter(&self, incoming: &mut Incoming, reading: sunspec::MeterReading) {
        match self.meter_role {
            MeterRole::Grid => {
                let net = reading.real_power_w;
                incoming.power(SolarChannel::GridNet, net, SolarChannel::GridNet.role());
                if let Some(watts) = net {
                    incoming.power(
                        SolarChannel::GridImport,
                        Some(watts.max(0.0)),
                        SolarChannel::GridImport.role(),
                    );
                    incoming.power(
                        SolarChannel::GridExport,
                        Some((-watts).max(0.0)),
                        SolarChannel::GridExport.role(),
                    );
                }
                incoming.energy(
                    SolarChannel::GridImport,
                    reading.energy_imported_wh.map(|wh| wh / 1_000.0),
                );
                incoming.energy(
                    SolarChannel::GridExport,
                    reading.energy_exported_wh.map(|wh| wh / 1_000.0),
                );
            }
            MeterRole::Production => {
                incoming.power(
                    SolarChannel::Production,
                    reading.real_power_w,
                    SolarChannel::Production.role(),
                );
                incoming.energy(
                    SolarChannel::Production,
                    reading.energy_exported_wh.map(|wh| wh / 1_000.0),
                );
            }
            MeterRole::Consumption => {
                incoming.power(
                    SolarChannel::Consumption,
                    reading.real_power_w,
                    SolarChannel::Consumption.role(),
                );
                incoming.energy(
                    SolarChannel::Consumption,
                    reading.energy_imported_wh.map(|wh| wh / 1_000.0),
                );
            }
        }
    }

    fn fold_dsmr(
        &self,
        previous: &SolarState,
        next: &mut SolarState,
        bytes: &[u8],
    ) -> Vec<SolarEffect> {
        let reading = match dsmr::parse_telegram(bytes) {
            Ok(reading) => reading,
            Err(err) => return vec![dsmr_diagnostic("dsmr_telegram_unusable", &err)],
        };

        next.identity = Some(DeviceIdentity {
            manufacturer: None,
            model: reading.version.clone(),
            version: reading.version.clone(),
            serial: reading.meter_serial.clone().or(reading.identifier.clone()),
        });

        let import_w = reading.import_kw.map(|kw| kw * 1_000.0);
        let export_w = reading.export_kw.map(|kw| kw * 1_000.0);
        let mut incoming = Incoming::default();
        incoming.power(
            SolarChannel::GridImport,
            import_w,
            SolarChannel::GridImport.role(),
        );
        incoming.power(
            SolarChannel::GridExport,
            export_w,
            SolarChannel::GridExport.role(),
        );
        if let (Some(import), Some(export)) = (import_w, export_w) {
            incoming.power(
                SolarChannel::GridNet,
                Some(import - export),
                SolarChannel::GridNet.role(),
            );
        }
        incoming.energy(SolarChannel::GridImport, reading.import_kwh_total());
        incoming.energy(SolarChannel::GridExport, reading.export_kwh_total());

        commit(previous, next, incoming)
    }
}

/// Default SunSpec base register address.
pub const DEFAULT_SUNSPEC_BASE: u16 = 40_000;

/// Default Modbus unit id, matching the SolarEdge and most other defaults.
pub const DEFAULT_MODBUS_UNIT_ID: u8 = 1;

/// Returns `true` for a model whose data block this adapter wants to read.
fn wants_model_data(model: &ModelRef) -> bool {
    model.length <= MAX_READ_REGISTERS
        && (model.model_id == sunspec::MODEL_COMMON
            || sunspec::is_inverter_model(model.model_id)
            || sunspec::is_meter_model(model.model_id))
}

/// A partial set of channel values one reply contributed.
#[derive(Debug, Default)]
struct Incoming {
    map: BTreeMap<SolarChannel, ChannelSnapshot>,
}

impl Incoming {
    fn power(&mut self, channel: SolarChannel, raw: Option<f64>, role: Option<SolarRole>) {
        let Some(raw) = raw else { return };
        let signed = role.is_some_and(SolarRole::is_signed);
        let Some(watts) = watts_of(raw, signed) else {
            return;
        };
        self.map.entry(channel).or_default().power_w = Some(watts);
    }

    fn energy(&mut self, channel: SolarChannel, raw: Option<f64>) {
        let Some(raw) = raw else { return };
        let Some(kwh) = kilowatt_hours_of(raw) else {
            return;
        };
        self.map.entry(channel).or_default().energy_kwh = Some(kwh);
    }

    fn level(&mut self, channel: SolarChannel, raw: Option<f64>) {
        let Some(raw) = raw else { return };
        let Some(level) = level_of(raw) else {
            return;
        };
        self.map.entry(channel).or_default().level = Some(level);
    }
}

/// Merges the incoming values into the state and describes the changes.
fn commit(previous: &SolarState, next: &mut SolarState, incoming: Incoming) -> Vec<SolarEffect> {
    let mut effects = Vec::new();
    for (channel, patch) in incoming.map {
        let prior = previous.channels.get(&channel).copied();
        let mut merged = prior.unwrap_or_default();
        if patch.power_w.is_some() {
            merged.power_w = patch.power_w;
        }
        if patch.energy_kwh.is_some() {
            merged.energy_kwh = patch.energy_kwh;
        }
        if patch.level.is_some() {
            merged.level = patch.level;
        }
        if merged.is_empty() {
            continue;
        }

        let Ok(key) = channel_key(channel) else {
            continue;
        };
        if prior.is_none() {
            effects.push(SolarEffect::MountThing {
                key: key.clone(),
                emitted: tags(channel.emitted_tags()),
            });
        }
        emit_channel(prior, &merged, channel, &key, &mut effects);
        next.channels.insert(channel, merged);
    }
    effects
}

/// Emits one Fact per changed point of a channel.
fn emit_channel(
    prior: Option<ChannelSnapshot>,
    merged: &ChannelSnapshot,
    channel: SolarChannel,
    key: &ThingKey,
    effects: &mut Vec<SolarEffect>,
) {
    let before = prior.unwrap_or_default();

    if let Some(watts) = merged.power_w {
        if before.power_w != Some(watts) {
            effects.push(SolarEffect::EmitFact {
                key: key.clone(),
                schema: tag(POWER_SCHEMA_TAG),
                payload: power_payload(watts, channel.role()),
            });
        }
    }
    if let Some(kwh) = merged.energy_kwh {
        if before.energy_kwh != Some(kwh) {
            effects.push(SolarEffect::EmitFact {
                key: key.clone(),
                schema: tag(ENERGY_SCHEMA_TAG),
                payload: energy_payload(kwh, channel.role()),
            });
        }
    }
    if let Some(level) = merged.level {
        if before.level != Some(level) {
            effects.push(SolarEffect::EmitFact {
                key: key.clone(),
                schema: tag(BATTERY_SCHEMA_TAG),
                payload: battery_payload(level, merged.power_w),
            });
        }
    }
}

fn power_payload(watts: f64, role: Option<SolarRole>) -> Value {
    let mut payload = json!({ "watts": watts });
    if let Some(role) = role {
        payload["role"] = json!(role.as_str());
    }
    payload
}

fn energy_payload(kwh: f64, role: Option<SolarRole>) -> Value {
    let mut payload = json!({ "kwh": kwh, "cumulative": true });
    if let Some(role) = role {
        payload["role"] = json!(role.as_str());
    }
    payload
}

/// `level` is a fraction here and goes on the bus in percent, as every `battery@1` does.
fn battery_payload(level: f64, watts: Option<f64>) -> Value {
    let percent = round3(level * 100.0);
    let mut payload = json!({ "level": percent, "percent": percent });
    if let Some(watts) = watts {
        payload["watts"] = json!(watts);
        payload["charging"] = json!(watts > 0.0);
    }
    payload
}

/// Accepts a power reading only when it is finite, in range and correctly signed.
fn watts_of(raw: f64, signed: bool) -> Option<f64> {
    if !raw.is_finite() {
        return None;
    }
    if !signed && raw < 0.0 {
        return None;
    }
    if raw.abs() > MAX_POWER_WATTS {
        return None;
    }
    Some(round3(raw))
}

/// Accepts an energy counter only when it is finite, non-negative and in range.
fn kilowatt_hours_of(raw: f64) -> Option<f64> {
    if !raw.is_finite() || raw < 0.0 || raw > MAX_ENERGY_KWH {
        return None;
    }
    Some(round3(raw))
}

/// Accepts a state of charge only when it is finite and within `0.0..=1.0`.
fn level_of(raw: f64) -> Option<f64> {
    if !raw.is_finite() || !(0.0..=1.0).contains(&raw) {
        return None;
    }
    Some(round3(raw))
}

fn round3(value: f64) -> f64 {
    (value * 1_000.0).round() / 1_000.0
}

fn transport_failure_code(purpose: RequestPurpose) -> &'static str {
    match purpose {
        RequestPurpose::EnvoyProduction => "envoy_production_transport_failed",
        RequestPurpose::EnvoyMeters => "envoy_meters_transport_failed",
        RequestPurpose::SunSpecSignature => "sunspec_signature_transport_failed",
        RequestPurpose::SunSpecModelHeader => "sunspec_model_header_transport_failed",
        RequestPurpose::SunSpecModelData { .. } => "sunspec_model_data_transport_failed",
        RequestPurpose::DsmrTelegram => "dsmr_telegram_transport_failed",
    }
}

fn diagnostic(code: &'static str, message: impl Into<String>) -> SolarEffect {
    SolarEffect::Diagnostic {
        code,
        message: sanitize_text(&message.into()),
    }
}

fn envoy_diagnostic(code: &'static str, err: &EnvoyError) -> SolarEffect {
    diagnostic(code, err.to_string())
}

fn sunspec_diagnostic(code: &'static str, err: &SunSpecError) -> SolarEffect {
    diagnostic(code, err.to_string())
}

fn dsmr_diagnostic(code: &'static str, err: &DsmrError) -> SolarEffect {
    diagnostic(code, err.to_string())
}

/// Builds a schema tag from one of this module's compile-time constants.
///
/// Every caller passes a literal from the tag constants above, all of which satisfy `SchemaTag`'s
/// grammar; `codec_schema_tags_are_all_valid` pins that, so the `expect` can never fire.
fn tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("every tag this module uses is a static, valid schema tag")
}

fn tags(raw: Vec<&'static str>) -> Vec<SchemaTag> {
    raw.into_iter().map(tag).collect()
}

impl fmt::Display for SolarDialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for SolarChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for SolarRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for MeterRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsmr::crc16_arc;

    fn fact<'a>(effects: &'a [SolarEffect], key: &str, schema: &str) -> Option<&'a Value> {
        effects.iter().find_map(|effect| match effect {
            SolarEffect::EmitFact {
                key: fact_key,
                schema: fact_schema,
                payload,
            } if fact_key.as_str() == key && fact_schema.as_str() == schema => Some(payload),
            _ => None,
        })
    }

    fn mounts(effects: &[SolarEffect]) -> Vec<String> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                SolarEffect::MountThing { key, .. } => Some(key.as_str().to_string()),
                _ => None,
            })
            .collect()
    }

    fn diagnostics(effects: &[SolarEffect]) -> Vec<&'static str> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                SolarEffect::Diagnostic { code, .. } => Some(*code),
                _ => None,
            })
            .collect()
    }

    const ENVOY_PRODUCTION: &str = r#"{
        "production": [{ "type": "inverters", "activeCount": 12, "wNow": 1234.5,
                         "whLifetime": 1234567.0 }],
        "consumption": [{ "type": "eim", "measurementType": "total-consumption",
                          "wNow": 1802.3, "whLifetime": 3456789.0 }],
        "storage": [{ "type": "acb", "wNow": -120.0, "percentFull": 80 }]
    }"#;

    const ENVOY_METERS: &str = r#"[
        { "eid": 1, "meterType": "net", "activePower": -123.4,
          "energyImported": 1000000.0, "energyExported": 2000000.0 }
    ]"#;

    /// A sealed DSMR telegram with both tariff registers and both power registers.
    fn dsmr_telegram(import_kwh: f64, export_kwh: f64, import_kw: f64, export_kw: f64) -> Vec<u8> {
        let body = format!(
            concat!(
                "/XMX5LGBBFG1234567890\r\n",
                "1-3:0.2.8(50)\r\n",
                "0-0:96.1.1(4530303234)\r\n",
                "1-0:1.8.1({:09.3}*kWh)\r\n",
                "1-0:1.8.2({:09.3}*kWh)\r\n",
                "1-0:2.8.1({:09.3}*kWh)\r\n",
                "1-0:2.8.2({:09.3}*kWh)\r\n",
                "1-0:1.7.0({:06.3}*kW)\r\n",
                "1-0:2.7.0({:06.3}*kW)\r\n",
            ),
            import_kwh, 0.0, export_kwh, 0.0, import_kw, export_kw
        );
        let mut bytes = body.into_bytes();
        bytes.push(b'!');
        let crc = crc16_arc(&bytes);
        bytes.extend_from_slice(format!("{crc:04X}").as_bytes());
        bytes
    }

    /// Drives a SunSpec codec through a full scan and returns the resulting state.
    fn scanned_state(codec: &SolarCodec, chain: &[(u16, u16)]) -> SolarState {
        let (mut state, effects) = codec.reduce(
            &SolarState::default(),
            SolarInput::SunSpecRegisters {
                purpose: RequestPurpose::SunSpecSignature,
                transaction_id: 0,
                start: codec.sunspec_base(),
                registers: vec![
                    sunspec::SUNSPEC_SIGNATURE_HIGH,
                    sunspec::SUNSPEC_SIGNATURE_LOW,
                ],
            },
        );
        assert!(effects.is_empty(), "a good signature is silent");

        for (model_id, length) in chain {
            let cursor = state.scan.cursor;
            state = codec
                .reduce(
                    &state,
                    SolarInput::SunSpecRegisters {
                        purpose: RequestPurpose::SunSpecModelHeader,
                        transaction_id: 1,
                        start: cursor,
                        registers: vec![*model_id, *length],
                    },
                )
                .0;
        }
        let cursor = state.scan.cursor;
        state = codec
            .reduce(
                &state,
                SolarInput::SunSpecRegisters {
                    purpose: RequestPurpose::SunSpecModelHeader,
                    transaction_id: 2,
                    start: cursor,
                    registers: vec![sunspec::MODEL_END, 0],
                },
            )
            .0;
        state
    }

    /// An inverter data block reporting 542.3 W and 1 234 567 Wh.
    fn inverter_registers() -> Vec<u16> {
        let mut registers = vec![0u16; usize::from(sunspec::INVERTER_DATA_LEN)];
        registers[sunspec::INVERTER_W] = 5_423;
        registers[sunspec::INVERTER_W_SF] = (-1i16) as u16;
        registers[sunspec::INVERTER_WH] = 0x0012;
        registers[sunspec::INVERTER_WH + 1] = 0xD687;
        registers[sunspec::INVERTER_WH_SF] = 0;
        registers
    }

    /// A grid meter data block reporting -125.0 W, 5 000 kWh imported and 2 000 kWh exported.
    fn meter_registers() -> Vec<u16> {
        let mut registers = vec![0u16; usize::from(sunspec::METER_DATA_LEN)];
        registers[sunspec::METER_W] = (-1_250i16) as u16;
        registers[sunspec::METER_W_SF] = (-1i16) as u16;
        registers[sunspec::METER_TOT_WH_IMP] = 0;
        registers[sunspec::METER_TOT_WH_IMP + 1] = 5_000;
        registers[sunspec::METER_TOT_WH_EXP] = 0;
        registers[sunspec::METER_TOT_WH_EXP + 1] = 2_000;
        registers[sunspec::METER_TOT_WH_SF] = 3;
        registers
    }

    #[test]
    fn codec_schema_tags_are_all_valid() {
        for raw in [POWER_SCHEMA_TAG, ENERGY_SCHEMA_TAG, BATTERY_SCHEMA_TAG] {
            assert!(SchemaTag::new(raw).is_ok(), "{raw} must be a valid tag");
        }
        for raw in CRITICAL_SCHEMA_TAGS {
            assert!(is_critical_schema_tag(raw));
        }
        assert!(!is_critical_schema_tag(POWER_SCHEMA_TAG));
    }

    #[test]
    fn every_channel_key_round_trips() {
        for channel in SolarChannel::ALL {
            let key = channel_key(channel).expect("a key");
            assert_eq!(key.as_str(), channel.as_str());
            assert_eq!(parse_channel_key(&key), Ok(channel));
        }
        assert!(parse_channel_key(&ThingKey::new("production/extra").unwrap()).is_err());
        assert!(parse_channel_key(&ThingKey::new("inverter").unwrap()).is_err());
    }

    #[test]
    fn roles_use_the_energy_adapter_vocabulary() {
        assert_eq!(SolarChannel::Production.role(), Some(SolarRole::Solar));
        assert_eq!(SolarChannel::Consumption.role(), None);
        assert_eq!(SolarChannel::GridNet.role(), Some(SolarRole::GridNet));
        assert_eq!(SolarRole::GridNet.as_str(), "grid_net");
        assert_eq!(SolarRole::BatteryNet.as_str(), "battery_net");
        assert!(SolarRole::GridNet.is_signed());
        assert!(!SolarRole::Solar.is_signed());
        assert_eq!(
            SolarChannel::Battery.emitted_tags(),
            vec![POWER_SCHEMA_TAG, BATTERY_SCHEMA_TAG]
        );
        assert_eq!(
            SolarChannel::Production.emitted_tags(),
            vec![POWER_SCHEMA_TAG, ENERGY_SCHEMA_TAG]
        );
    }

    #[test]
    fn an_envoy_production_document_mounts_and_emits() {
        let codec = SolarCodec::envoy();
        let state = SolarState::default();
        let (next, effects) = codec.reduce(
            &state,
            SolarInput::EnvoyProduction {
                body: ENVOY_PRODUCTION.as_bytes().to_vec(),
            },
        );

        assert_eq!(
            mounts(&effects),
            vec!["production", "consumption", "battery"]
        );
        assert_eq!(
            fact(&effects, "production", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": 1234.5, "role": "solar" }))
        );
        assert_eq!(
            fact(&effects, "production", ENERGY_SCHEMA_TAG),
            Some(&json!({ "kwh": 1234.567, "cumulative": true, "role": "solar" }))
        );
        // Consumption carries no role: the energy adapter has no vocabulary for site load.
        assert_eq!(
            fact(&effects, "consumption", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": 1802.3 }))
        );
        assert_eq!(
            fact(&effects, "battery", BATTERY_SCHEMA_TAG),
            Some(&json!({
                "level": 80.0,
                "percent": 80.0,
                "watts": -120.0,
                "charging": false
            }))
        );
        assert_eq!(
            fact(&effects, "battery", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": -120.0, "role": "battery_net" }))
        );
        assert!(next.polled);
        assert_eq!(next.channels.len(), 3);
    }

    #[test]
    fn an_envoy_net_meter_splits_signed_power_into_import_and_export() {
        let codec = SolarCodec::envoy();
        let (next, effects) = codec.reduce(
            &SolarState::default(),
            SolarInput::EnvoyMeters {
                body: ENVOY_METERS.as_bytes().to_vec(),
            },
        );

        assert_eq!(
            fact(&effects, "grid-net", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": -123.4, "role": "grid_net" }))
        );
        assert_eq!(
            fact(&effects, "grid-import", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": 0.0, "role": "grid_import" }))
        );
        assert_eq!(
            fact(&effects, "grid-export", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": 123.4, "role": "grid_export" }))
        );
        assert_eq!(
            fact(&effects, "grid-import", ENERGY_SCHEMA_TAG),
            Some(&json!({ "kwh": 1000.0, "cumulative": true, "role": "grid_import" }))
        );
        assert_eq!(
            fact(&effects, "grid-export", ENERGY_SCHEMA_TAG),
            Some(&json!({ "kwh": 2000.0, "cumulative": true, "role": "grid_export" }))
        );
        assert_eq!(next.channels.len(), 3);
    }

    #[test]
    fn an_unchanged_reply_produces_no_effects() {
        let codec = SolarCodec::envoy();
        let (state, first) = codec.reduce(
            &SolarState::default(),
            SolarInput::EnvoyProduction {
                body: ENVOY_PRODUCTION.as_bytes().to_vec(),
            },
        );
        assert!(!first.is_empty());
        let (_, again) = codec.reduce(
            &state,
            SolarInput::EnvoyProduction {
                body: ENVOY_PRODUCTION.as_bytes().to_vec(),
            },
        );
        assert!(again.is_empty(), "an identical reply must be silent");
    }

    #[test]
    fn two_replies_in_one_cycle_merge_rather_than_replace() {
        let codec = SolarCodec::envoy();
        let (state, _) = codec.reduce(
            &SolarState::default(),
            SolarInput::EnvoyProduction {
                body: ENVOY_PRODUCTION.as_bytes().to_vec(),
            },
        );
        let (merged, effects) = codec.reduce(
            &state,
            SolarInput::EnvoyMeters {
                body: ENVOY_METERS.as_bytes().to_vec(),
            },
        );
        // The meters reply adds grid channels without dropping the production ones.
        assert_eq!(merged.channels.len(), 6);
        assert!(merged.channels.contains_key(&SolarChannel::Production));
        assert!(merged.channels.contains_key(&SolarChannel::GridNet));
        assert_eq!(
            mounts(&effects),
            vec!["grid-import", "grid-export", "grid-net"]
        );
    }

    #[test]
    fn an_unusable_envoy_body_is_a_diagnostic_not_a_panic() {
        let codec = SolarCodec::envoy();
        let (_, effects) = codec.reduce(
            &SolarState::default(),
            SolarInput::EnvoyProduction {
                body: b"not json".to_vec(),
            },
        );
        assert_eq!(diagnostics(&effects), vec!["envoy_production_unusable"]);

        let (_, effects) = codec.reduce(
            &SolarState::default(),
            SolarInput::EnvoyMeters {
                body: b"{}".to_vec(),
            },
        );
        assert_eq!(diagnostics(&effects), vec!["envoy_meters_unusable"]);
    }

    #[test]
    fn a_sunspec_scan_walks_the_chain_and_then_reads_the_models() {
        let codec = SolarCodec::sunspec();
        let state = SolarState::default();
        assert!(codec.wants_scan(&state));
        assert_eq!(codec.poll_requests(&state).len(), 1);

        let state = scanned_state(
            &codec,
            &[
                (sunspec::MODEL_COMMON, 66),
                (sunspec::MODEL_INVERTER_THREE, sunspec::INVERTER_DATA_LEN),
                (sunspec::MODEL_METER_WYE, sunspec::METER_DATA_LEN),
            ],
        );

        assert!(state.scan.done);
        assert!(!codec.wants_scan(&state));
        assert_eq!(state.scan.models.len(), 3);
        assert_eq!(state.scan.models[0].data_address, 40_004);
        assert_eq!(state.scan.models[1].data_address, 40_072);
        assert_eq!(state.scan.models[2].data_address, 40_124);

        let requests = codec.poll_requests(&state);
        assert_eq!(requests.len(), 3);
        assert!(matches!(
            requests[1],
            WireRequest::ModbusRead {
                purpose: RequestPurpose::SunSpecModelData { model_id: 103 },
                start: 40_072,
                quantity: 50,
                ..
            }
        ));
    }

    #[test]
    fn a_missing_signature_is_reported_and_retried() {
        let codec = SolarCodec::sunspec();
        let (state, effects) = codec.reduce(
            &SolarState::default(),
            SolarInput::SunSpecRegisters {
                purpose: RequestPurpose::SunSpecSignature,
                transaction_id: 7,
                start: 40_000,
                registers: vec![0, 0],
            },
        );
        assert_eq!(diagnostics(&effects), vec!["sunspec_signature_missing"]);
        assert!(!state.scan.signature_checked);
        assert!(codec.wants_scan(&state));
        assert_eq!(state.next_transaction_id, 8);
    }

    #[test]
    fn a_mis_correlated_sunspec_reply_is_refused() {
        let codec = SolarCodec::sunspec();
        let (_, effects) = codec.reduce(
            &SolarState::default(),
            SolarInput::SunSpecRegisters {
                purpose: RequestPurpose::SunSpecSignature,
                transaction_id: 0,
                start: 12_345,
                registers: vec![
                    sunspec::SUNSPEC_SIGNATURE_HIGH,
                    sunspec::SUNSPEC_SIGNATURE_LOW,
                ],
            },
        );
        assert_eq!(diagnostics(&effects), vec!["sunspec_reply_mismatch"]);

        let (_, effects) = codec.reduce(
            &SolarState::default(),
            SolarInput::SunSpecRegisters {
                purpose: RequestPurpose::SunSpecModelData { model_id: 103 },
                transaction_id: 0,
                start: 40_072,
                registers: vec![0; 50],
            },
        );
        assert_eq!(diagnostics(&effects), vec!["sunspec_unknown_model"]);
    }

    #[test]
    fn a_float_model_is_reported_and_not_read() {
        let codec = SolarCodec::sunspec();
        let state = scanned_state(
            &codec,
            &[(
                sunspec::MODEL_INVERTER_FLOAT_THREE,
                sunspec::INVERTER_DATA_LEN,
            )],
        );
        assert_eq!(state.scan.models.len(), 1);
        assert!(codec.poll_requests(&state).is_empty());
    }

    #[test]
    fn a_broken_chain_stops_the_scan() {
        let codec = SolarCodec::sunspec();
        let mut state = SolarState::default();
        state.scan.signature_checked = true;
        state.scan.cursor = 40_002;

        let (next, effects) = codec.reduce(
            &state,
            SolarInput::SunSpecRegisters {
                purpose: RequestPurpose::SunSpecModelHeader,
                transaction_id: 1,
                start: 40_002,
                registers: vec![sunspec::MODEL_COMMON, 0],
            },
        );
        assert_eq!(diagnostics(&effects), vec!["sunspec_model_unusable"]);
        assert!(next.scan.done);
    }

    #[test]
    fn a_sunspec_inverter_and_meter_become_totem_channels() {
        let codec = SolarCodec::sunspec();
        let state = scanned_state(
            &codec,
            &[
                (sunspec::MODEL_INVERTER_THREE, sunspec::INVERTER_DATA_LEN),
                (sunspec::MODEL_METER_WYE, sunspec::METER_DATA_LEN),
            ],
        );

        let inverter_start = state.scan.models[0].data_address;
        let meter_start = state.scan.models[1].data_address;

        let (state, inverter_effects) = codec.reduce(
            &state,
            SolarInput::SunSpecRegisters {
                purpose: RequestPurpose::SunSpecModelData { model_id: 103 },
                transaction_id: 3,
                start: inverter_start,
                registers: inverter_registers(),
            },
        );
        assert_eq!(
            fact(&inverter_effects, "production", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": 542.3, "role": "solar" }))
        );
        assert_eq!(
            fact(&inverter_effects, "production", ENERGY_SCHEMA_TAG),
            Some(&json!({ "kwh": 1234.567, "cumulative": true, "role": "solar" }))
        );

        let (_, meter_effects) = codec.reduce(
            &state,
            SolarInput::SunSpecRegisters {
                purpose: RequestPurpose::SunSpecModelData { model_id: 203 },
                transaction_id: 4,
                start: meter_start,
                registers: meter_registers(),
            },
        );
        assert_eq!(
            fact(&meter_effects, "grid-net", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": -125.0, "role": "grid_net" }))
        );
        assert_eq!(
            fact(&meter_effects, "grid-export", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": 125.0, "role": "grid_export" }))
        );
        // TotWh_SF = 3 means the counters are already in kWh.
        assert_eq!(
            fact(&meter_effects, "grid-import", ENERGY_SCHEMA_TAG),
            Some(&json!({ "kwh": 5000.0, "cumulative": true, "role": "grid_import" }))
        );
        assert_eq!(
            fact(&meter_effects, "grid-export", ENERGY_SCHEMA_TAG),
            Some(&json!({ "kwh": 2000.0, "cumulative": true, "role": "grid_export" }))
        );
    }

    #[test]
    fn a_sunspec_meter_role_changes_the_mapping() {
        let codec = SolarCodec::sunspec().with_meter_role(MeterRole::Production);
        let state = scanned_state(
            &codec,
            &[(sunspec::MODEL_METER_WYE, sunspec::METER_DATA_LEN)],
        );
        let (_, effects) = codec.reduce(
            &state,
            SolarInput::SunSpecRegisters {
                purpose: RequestPurpose::SunSpecModelData { model_id: 203 },
                transaction_id: 1,
                start: state.scan.models[0].data_address,
                registers: meter_registers(),
            },
        );
        // The meter's real power is negative, which an unsigned production role must not carry.
        assert_eq!(fact(&effects, "production", POWER_SCHEMA_TAG), None);
        assert_eq!(
            fact(&effects, "production", ENERGY_SCHEMA_TAG),
            Some(&json!({ "kwh": 2000.0, "cumulative": true, "role": "solar" }))
        );
        // A grid-role codec would instead publish the same reading as signed grid power.
        let grid = SolarCodec::sunspec();
        let grid_state = scanned_state(
            &grid,
            &[(sunspec::MODEL_METER_WYE, sunspec::METER_DATA_LEN)],
        );
        let (_, grid_effects) = grid.reduce(
            &grid_state,
            SolarInput::SunSpecRegisters {
                purpose: RequestPurpose::SunSpecModelData { model_id: 203 },
                transaction_id: 1,
                start: grid_state.scan.models[0].data_address,
                registers: meter_registers(),
            },
        );
        assert_eq!(
            fact(&grid_effects, "grid-net", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": -125.0, "role": "grid_net" }))
        );
    }

    #[test]
    fn a_sunspec_common_model_becomes_the_device_identity() {
        let codec = SolarCodec::sunspec();
        let state = scanned_state(&codec, &[(sunspec::MODEL_COMMON, 66)]);
        let mut registers = vec![0u16; 66];
        for (index, pair) in b"SolarEdge".chunks(2).enumerate() {
            registers[sunspec::COMMON_MANUFACTURER.0 + index] =
                (u16::from(pair[0]) << 8) | u16::from(*pair.get(1).unwrap_or(&0));
        }
        let (next, effects) = codec.reduce(
            &state,
            SolarInput::SunSpecRegisters {
                purpose: RequestPurpose::SunSpecModelData { model_id: 1 },
                transaction_id: 1,
                start: state.scan.models[0].data_address,
                registers,
            },
        );
        assert!(effects.is_empty(), "identity is state, not a Fact");
        assert_eq!(
            next.identity.expect("an identity").manufacturer.as_deref(),
            Some("SolarEdge")
        );
    }

    #[test]
    fn a_dsmr_telegram_becomes_grid_channels() {
        let codec = SolarCodec::dsmr();
        let (next, effects) = codec.reduce(
            &SolarState::default(),
            SolarInput::DsmrTelegram {
                bytes: dsmr_telegram(123.456, 10.5, 0.123, 0.045),
            },
        );
        assert_eq!(
            fact(&effects, "grid-import", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": 123.0, "role": "grid_import" }))
        );
        assert_eq!(
            fact(&effects, "grid-export", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": 45.0, "role": "grid_export" }))
        );
        assert_eq!(
            fact(&effects, "grid-net", POWER_SCHEMA_TAG),
            Some(&json!({ "watts": 78.0, "role": "grid_net" }))
        );
        assert_eq!(
            fact(&effects, "grid-import", ENERGY_SCHEMA_TAG),
            Some(&json!({ "kwh": 123.456, "cumulative": true, "role": "grid_import" }))
        );
        assert_eq!(
            fact(&effects, "grid-export", ENERGY_SCHEMA_TAG),
            Some(&json!({ "kwh": 10.5, "cumulative": true, "role": "grid_export" }))
        );
        assert_eq!(
            next.identity.expect("an identity").serial.as_deref(),
            Some("4530303234")
        );
    }

    #[test]
    fn a_corrupt_dsmr_telegram_never_reaches_the_bus() {
        let codec = SolarCodec::dsmr();
        let mut bytes = dsmr_telegram(1.0, 1.0, 1.0, 1.0);
        bytes[20] = b'9';
        let (next, effects) =
            codec.reduce(&SolarState::default(), SolarInput::DsmrTelegram { bytes });
        assert_eq!(diagnostics(&effects), vec!["dsmr_telegram_unusable"]);
        assert!(next.channels.is_empty());
    }

    #[test]
    fn implausible_values_are_dropped_rather_than_clamped() {
        assert_eq!(watts_of(f64::NAN, true), None);
        assert_eq!(watts_of(f64::INFINITY, true), None);
        assert_eq!(watts_of(-1.0, false), None);
        assert_eq!(watts_of(-1.0, true), Some(-1.0));
        assert_eq!(watts_of(MAX_POWER_WATTS + 1.0, true), None);
        assert_eq!(watts_of(1.23456, true), Some(1.235));

        assert_eq!(kilowatt_hours_of(-0.001), None);
        assert_eq!(kilowatt_hours_of(MAX_ENERGY_KWH + 1.0), None);
        assert_eq!(kilowatt_hours_of(1.23456), Some(1.235));

        assert_eq!(level_of(-0.01), None);
        assert_eq!(level_of(1.01), None);
        assert_eq!(level_of(0.5), Some(0.5));
    }

    #[test]
    fn a_transport_failure_becomes_a_diagnostic() {
        let codec = SolarCodec::envoy();
        let (state, effects) = codec.reduce(
            &SolarState::default(),
            SolarInput::TransportFailed {
                purpose: RequestPurpose::EnvoyProduction,
                message: "connect to 192.168.0.20 timed out\r\nX: 1".to_string(),
            },
        );
        assert_eq!(state, SolarState::default());
        match &effects[0] {
            SolarEffect::Diagnostic { code, message } => {
                assert_eq!(*code, "envoy_production_transport_failed");
                assert!(!message.contains('\r'));
            }
            other => panic!("expected a diagnostic, got {other:?}"),
        }
    }

    #[test]
    fn a_reset_unmounts_everything() {
        let codec = SolarCodec::envoy();
        let (state, _) = codec.reduce(
            &SolarState::default(),
            SolarInput::EnvoyProduction {
                body: ENVOY_PRODUCTION.as_bytes().to_vec(),
            },
        );
        let (next, effects) = codec.reduce(&state, SolarInput::Reset);
        assert_eq!(next, SolarState::default());
        assert_eq!(effects.len(), 3);
        assert!(effects
            .iter()
            .all(|effect| matches!(effect, SolarEffect::RemoveThing { .. })));
    }

    #[test]
    fn poll_requests_never_carry_a_device_supplied_target() {
        let codec = SolarCodec::envoy();
        for request in codec.poll_requests(&SolarState::default()) {
            match request {
                WireRequest::HttpGet { path, .. } => {
                    assert!(path == envoy::PRODUCTION_PATH || path == envoy::METERS_PATH);
                }
                other => panic!("an Envoy poll must be HTTP, got {other:?}"),
            }
        }
    }
}
