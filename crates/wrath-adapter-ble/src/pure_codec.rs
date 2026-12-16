//! Pure functional core of the passive Bluetooth Low Energy sensor Adapter.
//!
//! Every decision this Adapter makes lives here: which Wrath paths exist, which schema each
//! path publishes, which advertisement decodes to which fact, and when a fact is worth
//! publishing again. The module is a total function from values to values — no socket, no
//! clock, no locks, no interior mutability, no randomness, no logging, no filesystem and no
//! code path that can abort the process — so a recorded sequence of advertisements replays to
//! exactly the same effects.
//!
//! # Algebra
//!
//! ```text
//! (BleState, BleInput) -> (BleState, Vec<BleEffect>)
//! ```
//!
//! published both as the free function [`reduce`] and as the stateful wrapper [`BleReducer`].
//! Determinism is structural: every collection is ordered (`BTreeMap` / `BTreeSet`), a path is
//! allocated once per device and never moves, and every string that reaches a path is built
//! from a fixed literal plus a sanitised slug.
//!
//! # Thing layout
//!
//! One device owns one Thing per capability it has actually reported, keyed
//! `<prefix>/<device-slug>/<capability>` under the Adapter's owned prefix. A capability Thing is
//! mounted the first time a reading for it arrives and advertises exactly one schema, so a
//! subscriber can grant, pin or ignore one measurement without touching the others. A device
//! that has never reported a capability owns no Thing for it: nothing is claimed that has not
//! been observed.
//!
//! A device with more than one button owns one Thing per button: `button` for the first,
//! `button-2` for the second, and so on.
//!
//! # Untrusted input
//!
//! An advertisement is a few dozen bytes from the air. Two things are contained here:
//!
//! - **The payload.** It is bounded before any decoder runs, and a device address only ever
//!   reaches a Wrath path through [`slugify_segment`] or [`mac_slug`], so a local name can
//!   never inject a separator, a traversal or a non-ASCII character.
//! - **The values.** Every reading is range-checked before it becomes a fact: humidity is
//!   clamped into `0.0..=100.0`, battery into `0..=100`, and a non-finite number produces no
//!   fact at all rather than a schema violation.
//!
//! # Deduplication
//!
//! Two independent rules, both pure:
//!
//! - **Retransmissions.** BTHome packet ids, MiBeacon frame counters and Ruuvi measurement
//!   sequence numbers all mean "this is the same measurement again". A frame whose token equals
//!   the previous token from that device is dropped whole. Turn this off with
//!   [`BleReducer::new`]'s second argument if a device is known to reuse its token.
//! - **Unchanged values.** Only changed sensor readings are published. Each distinct
//!   button event is published even when its action matches the last one.
//!
//! # Readings that have no schema
//!
//! [`SensorReading`] carries several measurements this workspace has no canonical schema for:
//! moisture, occupancy, fine particulate and volatile-organic-compound concentrations, battery
//! voltage, transmit power and movement counts. They are decoded — so a frame is fully
//! understood and a future schema needs no new decoder — and deliberately produce no fact.
//! Inventing a schema for each would be a decision this Adapter should not make on its own.

use std::collections::{BTreeMap, BTreeSet};

use wrath_adapter_sdk::{HumidityReading, TemperatureReading};

use crate::adv::{local_name, MacAddress, RawAdvertisement, MAX_ADV_PAYLOAD_LEN};
use crate::bthome::{decode_bthome, BthomeButtonEvent, BthomeFrame, BthomeObject};
use crate::hex::decode_hex;
use crate::mibeacon::{decode_mibeacon, MibeaconDoorState, MibeaconFrame, MibeaconObject};
use crate::ruuvi::{decode_ruuvi, RuuviRawV2};
use crate::schemas::{
    BatteryReading, BleAdvertisementPayload, ButtonPress, Co2Reading, ContactReading,
    IlluminanceReading, MotionReading, PressureReading,
};
use crate::switchbot::{decode_switchbot, ContactState as SwitchBotContactState, SwitchBotReading};

/// Upper bound on how many devices this projection tracks; later addresses are ignored.
pub const MAX_DEVICES: usize = 256;
/// Ceiling on how many distinct paths may ever be allocated.
///
/// Paths are never freed, so a device that keeps renaming itself cannot grow the bookkeeping
/// without bound. Once this many paths exist a *new* path is refused; an existing one still
/// works.
pub const MAX_TOTAL_PATHS: usize = 4096;
/// Highest numeric suffix tried when a device slug is already taken.
pub const MAX_PATH_SUFFIX: u32 = 64;
/// Longest slug, in characters, that a device label may produce.
pub const MAX_SLUG_CHARS: usize = 32;
/// How many characters of a device label are inspected before slugging.
pub const MAX_LABEL_CHARS: usize = 64;
/// Slug prefix used when an advertisement carries no usable local name.
pub const FALLBACK_SLUG: &str = "ble";
/// Battery level at or below which a battery fact reports `low` when the device says nothing.
pub const LOW_BATTERY_PERCENT: f64 = 20.0;
/// Upper bound on how many readings one advertisement may contribute.
pub const MAX_READINGS_PER_FRAME: usize = 32;
/// Upper bound on how many buttons one device may report; later positions are ignored.
pub const MAX_BUTTONS_PER_DEVICE: u8 = 16;
/// Longest `source` string a bus advertisement payload may carry.
pub const MAX_SOURCE_NAME_BYTES: usize = 64;

/// Which advertisement format a device speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BleProtocol {
    /// BTHome v2.
    Bthome,
    /// RuuviTag RAWv2.
    Ruuvi,
    /// SwitchBot broadcast.
    SwitchBot,
    /// Xiaomi MiBeacon.
    Mibeacon,
}

/// A per-format token that identifies one measurement, used to drop retransmissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupToken {
    /// BTHome object `0x00`.
    BthomePacketId(u8),
    /// MiBeacon frame counter.
    MibeaconCounter(u8),
    /// Ruuvi measurement sequence number.
    RuuviSequence(u16),
}

/// Which Wrath schema a capability Thing publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BleSchema {
    /// `temperature@1`.
    Temperature,
    /// `humidity@1`.
    Humidity,
    /// `pressure@1`.
    Pressure,
    /// `illuminance@1`.
    Illuminance,
    /// `contact@1`.
    Contact,
    /// `motion@1`.
    Motion,
    /// `co2@1`.
    Co2,
    /// `battery@1`.
    Battery,
    /// `button@1`.
    Button,
}

impl BleSchema {
    /// Every schema this Adapter can emit, in declaration order.
    pub const ALL: [BleSchema; 9] = [
        BleSchema::Temperature,
        BleSchema::Humidity,
        BleSchema::Pressure,
        BleSchema::Illuminance,
        BleSchema::Contact,
        BleSchema::Motion,
        BleSchema::Co2,
        BleSchema::Battery,
        BleSchema::Button,
    ];

    /// Path segment of the Thing that publishes this schema.
    pub const fn segment(self) -> &'static str {
        match self {
            Self::Temperature => "temperature",
            Self::Humidity => "humidity",
            Self::Pressure => "pressure",
            Self::Illuminance => "illuminance",
            Self::Contact => "contact",
            Self::Motion => "motion",
            Self::Co2 => "co2",
            Self::Battery => "battery",
            Self::Button => "button",
        }
    }
}

/// One normalized Wrath fact the shell should publish on a mounted Thing.
#[derive(Debug, Clone, PartialEq)]
pub enum BleFact {
    /// `temperature@1` payload.
    Temperature(TemperatureReading),
    /// `humidity@1` payload.
    Humidity(HumidityReading),
    /// `pressure@1` payload.
    Pressure(PressureReading),
    /// `illuminance@1` payload.
    Illuminance(IlluminanceReading),
    /// `contact@1` payload.
    Contact(ContactReading),
    /// `motion@1` payload.
    Motion(MotionReading),
    /// `co2@1` payload.
    Co2(Co2Reading),
    /// `battery@1` payload.
    Battery(BatteryReading),
    /// `button@1` payload.
    Button(ButtonPress),
}

enum Publication<'a> {
    State(&'a BleFact),
    Momentary,
}

impl BleFact {
    fn publication(&self) -> Publication<'_> {
        match self {
            Self::Button(_) => Publication::Momentary,
            Self::Temperature(_)
            | Self::Humidity(_)
            | Self::Pressure(_)
            | Self::Illuminance(_)
            | Self::Contact(_)
            | Self::Motion(_)
            | Self::Co2(_)
            | Self::Battery(_) => Publication::State(self),
        }
    }

    /// Returns the schema this fact is published under.
    pub const fn schema(&self) -> BleSchema {
        match self {
            Self::Temperature(_) => BleSchema::Temperature,
            Self::Humidity(_) => BleSchema::Humidity,
            Self::Pressure(_) => BleSchema::Pressure,
            Self::Illuminance(_) => BleSchema::Illuminance,
            Self::Contact(_) => BleSchema::Contact,
            Self::Motion(_) => BleSchema::Motion,
            Self::Co2(_) => BleSchema::Co2,
            Self::Battery(_) => BleSchema::Battery,
            Self::Button(_) => BleSchema::Button,
        }
    }
}

/// A button action word this Adapter publishes under `button@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonAction {
    /// BTHome event id `0x01`.
    Press,
    /// BTHome event id `0x02`.
    DoublePress,
    /// BTHome event id `0x03`.
    TriplePress,
    /// BTHome event id `0x04`.
    LongPress,
    /// BTHome event id `0x05`.
    LongDoublePress,
    /// BTHome event id `0x06`.
    LongTriplePress,
    /// BTHome event id `0x80`.
    HoldPress,
    /// BTHome event id `0x81`.
    HoldRelease,
}

impl ButtonAction {
    /// The word published in a `button@1` payload.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Press => "press",
            Self::DoublePress => "double_press",
            Self::TriplePress => "triple_press",
            Self::LongPress => "long_press",
            Self::LongDoublePress => "long_double_press",
            Self::LongTriplePress => "long_triple_press",
            Self::HoldPress => "hold_press",
            Self::HoldRelease => "hold_release",
        }
    }

    /// Maps a BTHome button event onto an action word.
    ///
    /// Returns `None` for the "no event at this button position" id and for an id this
    /// Adapter does not know, so neither becomes a fact.
    pub const fn from_bthome(event: BthomeButtonEvent) -> Option<Self> {
        match event {
            BthomeButtonEvent::Press => Some(Self::Press),
            BthomeButtonEvent::DoublePress => Some(Self::DoublePress),
            BthomeButtonEvent::TriplePress => Some(Self::TriplePress),
            BthomeButtonEvent::LongPress => Some(Self::LongPress),
            BthomeButtonEvent::LongDoublePress => Some(Self::LongDoublePress),
            BthomeButtonEvent::LongTriplePress => Some(Self::LongTriplePress),
            BthomeButtonEvent::HoldPress => Some(Self::HoldPress),
            BthomeButtonEvent::HoldRelease => Some(Self::HoldRelease),
            BthomeButtonEvent::None | BthomeButtonEvent::Unknown(_) => None,
        }
    }
}

/// One measurement taken out of an advertisement, before it is mapped to a schema.
///
/// The variants after [`SensorReading::Button`] have no canonical Wrath schema in this
/// workspace; they are decoded and then dropped on purpose.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SensorReading {
    /// Temperature in degrees Celsius.
    Temperature {
        /// Degrees Celsius.
        celsius: f64,
    },
    /// Relative humidity in percent.
    Humidity {
        /// Percent, before clamping.
        percent: f64,
    },
    /// Barometric pressure in hectopascals.
    Pressure {
        /// Hectopascals.
        hectopascal: f64,
    },
    /// Illuminance in lux.
    Illuminance {
        /// Lux.
        lux: f64,
    },
    /// A door, window or opening.
    Contact {
        /// Whether it is open.
        open: bool,
    },
    /// Movement.
    Motion {
        /// Whether movement is detected.
        detected: bool,
    },
    /// Carbon-dioxide concentration.
    Co2 {
        /// Parts per million.
        ppm: u32,
    },
    /// Battery level.
    Battery {
        /// Percent, before clamping.
        percent: u8,
        /// Explicit low-battery flag, when the device reports one.
        low: Option<bool>,
    },
    /// A button press at a zero-based button position.
    Button {
        /// Zero-based button position.
        index: u8,
        /// Action reported.
        action: ButtonAction,
    },
    /// Soil or surface moisture in percent; no canonical schema.
    Moisture {
        /// Percent.
        percent: f64,
    },
    /// Area occupancy; no canonical schema.
    Occupancy {
        /// Whether the area is occupied.
        occupied: bool,
    },
    /// Fine particulate concentration; no canonical schema.
    Pm25 {
        /// Micrograms per cubic metre.
        micrograms_per_cubic_metre: u16,
    },
    /// Volatile-organic-compound concentration; no canonical schema.
    Tvoc {
        /// Micrograms per cubic metre.
        micrograms_per_cubic_metre: u16,
    },
    /// Battery voltage; no canonical schema, because a voltage is not a percentage.
    BatteryVoltage {
        /// Millivolts.
        millivolts: u16,
    },
    /// Transmit power; no canonical schema.
    TxPower {
        /// dBm.
        dbm: i8,
    },
    /// Movement counter; no canonical schema.
    MovementCounter {
        /// Counter value.
        count: u8,
    },
    /// Vendor device-type identifier; no canonical schema.
    DeviceTypeId {
        /// Identifier.
        id: u16,
    },
}

/// One fact together with the capability Thing that should publish it.
#[derive(Debug, Clone, PartialEq)]
pub struct CapabilityFact {
    /// Schema of the capability Thing.
    pub schema: BleSchema,
    /// Zero-based index within the capability; only `button@1` uses a value above zero.
    pub index: u8,
    /// Fact payload.
    pub fact: BleFact,
}

/// One decoded advertisement, tagged with the format it was decoded as.
#[derive(Debug, Clone, PartialEq)]
pub enum DecodedFrame {
    /// A BTHome v2 frame.
    Bthome(BthomeFrame),
    /// A RuuviTag RAWv2 record.
    Ruuvi(RuuviRawV2),
    /// A SwitchBot broadcast.
    SwitchBot(SwitchBotReading),
    /// A MiBeacon frame.
    Mibeacon(MibeaconFrame),
}

impl DecodedFrame {
    /// Returns the format this frame was decoded as.
    pub const fn protocol(&self) -> BleProtocol {
        match self {
            Self::Bthome(_) => BleProtocol::Bthome,
            Self::Ruuvi(_) => BleProtocol::Ruuvi,
            Self::SwitchBot(_) => BleProtocol::SwitchBot,
            Self::Mibeacon(_) => BleProtocol::Mibeacon,
        }
    }
}

/// Decodes one advertising payload as the first format whose framing validates.
///
/// The order is fixed: SwitchBot, BTHome, MiBeacon, Ruuvi. The four formats key off different
/// service UUIDs or company identifiers, so the order only matters for a device that
/// broadcasts more than one of them at once, and a fixed order keeps the answer deterministic.
pub fn decode_advertisement(payload: &[u8]) -> Option<DecodedFrame> {
    if let Ok(reading) = decode_switchbot(payload) {
        return Some(DecodedFrame::SwitchBot(reading));
    }
    if let Ok(frame) = decode_bthome(payload) {
        return Some(DecodedFrame::Bthome(frame));
    }
    if let Ok(frame) = decode_mibeacon(payload) {
        return Some(DecodedFrame::Mibeacon(frame));
    }
    if let Ok(record) = decode_ruuvi(payload) {
        return Some(DecodedFrame::Ruuvi(record));
    }
    None
}

/// Returns the retransmission token a frame carries, if it carries one.
pub fn dedup_token(frame: &DecodedFrame) -> Option<DedupToken> {
    match frame {
        DecodedFrame::Bthome(BthomeFrame::Unencrypted { objects, .. }) => {
            objects.iter().find_map(|object| match object {
                BthomeObject::PacketId(id) => Some(DedupToken::BthomePacketId(*id)),
                _ => None,
            })
        }
        DecodedFrame::Mibeacon(MibeaconFrame::Plaintext { header, .. }) => {
            Some(DedupToken::MibeaconCounter(header.frame_counter))
        }
        DecodedFrame::Ruuvi(record) => record.measurement_sequence.map(DedupToken::RuuviSequence),
        DecodedFrame::Bthome(BthomeFrame::Encrypted(_))
        | DecodedFrame::Mibeacon(MibeaconFrame::Encrypted { .. })
        | DecodedFrame::SwitchBot(_) => None,
    }
}

fn readings_from_bthome(objects: &[BthomeObject]) -> Vec<SensorReading> {
    let mut out = Vec::new();
    let mut battery_percent: Option<u8> = None;
    let mut battery_low: Option<bool> = None;
    for object in objects {
        match *object {
            BthomeObject::PacketId(_) => {}
            BthomeObject::BatteryPercent(percent) => battery_percent = Some(percent),
            BthomeObject::BatteryLow(low) => battery_low = Some(low),
            BthomeObject::TemperatureCelsius(celsius) => {
                out.push(SensorReading::Temperature { celsius });
            }
            BthomeObject::HumidityPercent(percent) => {
                out.push(SensorReading::Humidity { percent });
            }
            BthomeObject::PressureHectopascal(hectopascal) => {
                out.push(SensorReading::Pressure { hectopascal });
            }
            BthomeObject::IlluminanceLux(lux) => {
                out.push(SensorReading::Illuminance { lux });
            }
            BthomeObject::MoisturePercent(percent) => {
                out.push(SensorReading::Moisture { percent });
            }
            BthomeObject::Co2Ppm(ppm) => {
                out.push(SensorReading::Co2 {
                    ppm: u32::from(ppm),
                });
            }
            BthomeObject::Pm25Micrograms(value) => {
                out.push(SensorReading::Pm25 {
                    micrograms_per_cubic_metre: value,
                });
            }
            BthomeObject::TvocMicrograms(value) => {
                out.push(SensorReading::Tvoc {
                    micrograms_per_cubic_metre: value,
                });
            }
            BthomeObject::Motion(detected) => {
                out.push(SensorReading::Motion { detected });
            }
            BthomeObject::Occupancy(occupied) => {
                out.push(SensorReading::Occupancy { occupied });
            }
            BthomeObject::ContactOpen(open) => {
                out.push(SensorReading::Contact { open });
            }
            BthomeObject::Button { index, event } => {
                if index < MAX_BUTTONS_PER_DEVICE {
                    if let Some(action) = ButtonAction::from_bthome(event) {
                        out.push(SensorReading::Button { index, action });
                    }
                }
            }
            BthomeObject::DeviceTypeId(id) => {
                out.push(SensorReading::DeviceTypeId { id });
            }
        }
    }
    if let Some(percent) = battery_percent {
        out.push(SensorReading::Battery {
            percent,
            low: battery_low,
        });
    }
    out
}

fn readings_from_ruuvi(record: &RuuviRawV2) -> Vec<SensorReading> {
    let mut out = Vec::new();
    if let Some(celsius) = record.temperature_celsius {
        out.push(SensorReading::Temperature { celsius });
    }
    if let Some(percent) = record.humidity_percent {
        out.push(SensorReading::Humidity { percent });
    }
    if let Some(pascal) = record.pressure_pascal {
        out.push(SensorReading::Pressure {
            hectopascal: f64::from(pascal) / 100.0,
        });
    }
    if let Some(millivolts) = record.battery_millivolts {
        out.push(SensorReading::BatteryVoltage { millivolts });
    }
    if let Some(dbm) = record.tx_power_dbm {
        out.push(SensorReading::TxPower { dbm });
    }
    if let Some(count) = record.movement_counter {
        out.push(SensorReading::MovementCounter { count });
    }
    out
}

fn readings_from_switchbot(reading: &SwitchBotReading) -> Vec<SensorReading> {
    let mut out = Vec::new();
    if let Some(celsius) = reading.temperature_celsius {
        out.push(SensorReading::Temperature { celsius });
    }
    if let Some(percent) = reading.humidity_percent {
        out.push(SensorReading::Humidity { percent });
    }
    if let Some(ppm) = reading.co2_ppm {
        out.push(SensorReading::Co2 {
            ppm: u32::from(ppm),
        });
    }
    out.push(SensorReading::Battery {
        percent: reading.battery_percent,
        low: None,
    });
    if let Some(detected) = reading.motion {
        out.push(SensorReading::Motion { detected });
    }
    if let Some(state) = reading.contact {
        let open = match state {
            SwitchBotContactState::Closed => false,
            SwitchBotContactState::Open | SwitchBotContactState::TimeoutNotClosed => true,
        };
        out.push(SensorReading::Contact { open });
    }
    out
}

fn readings_from_mibeacon(objects: &[MibeaconObject]) -> Vec<SensorReading> {
    let mut out = Vec::new();
    for object in objects {
        match *object {
            MibeaconObject::TemperatureCelsius(celsius) => {
                out.push(SensorReading::Temperature { celsius });
            }
            MibeaconObject::HumidityPercent(percent) => {
                out.push(SensorReading::Humidity { percent });
            }
            MibeaconObject::IlluminanceLux(lux) => {
                out.push(SensorReading::Illuminance {
                    lux: f64::from(lux),
                });
            }
            MibeaconObject::MoisturePercent(percent) => {
                out.push(SensorReading::Moisture {
                    percent: f64::from(percent),
                });
            }
            MibeaconObject::BatteryPercent(percent) => {
                out.push(SensorReading::Battery { percent, low: None });
            }
            MibeaconObject::TemperatureHumidity { celsius, percent } => {
                out.push(SensorReading::Temperature { celsius });
                out.push(SensorReading::Humidity { percent });
            }
            MibeaconObject::Idle { detected, .. } => {
                out.push(SensorReading::Motion { detected });
            }
            MibeaconObject::Door(state) => {
                if !matches!(state, MibeaconDoorState::Unknown(_)) {
                    out.push(SensorReading::Contact {
                        open: state.is_open(),
                    });
                }
            }
            MibeaconObject::MotionWithLight { detected, lux } => {
                out.push(SensorReading::Motion { detected });
                out.push(SensorReading::Illuminance {
                    lux: f64::from(lux),
                });
            }
        }
    }
    out
}

/// Turns one decoded frame into every measurement it carries.
pub fn readings_from_frame(frame: &DecodedFrame) -> Vec<SensorReading> {
    let mut out = match frame {
        DecodedFrame::Bthome(BthomeFrame::Unencrypted { objects, .. }) => {
            readings_from_bthome(objects)
        }
        DecodedFrame::Bthome(BthomeFrame::Encrypted(_)) => Vec::new(),
        DecodedFrame::Ruuvi(record) => readings_from_ruuvi(record),
        DecodedFrame::SwitchBot(reading) => readings_from_switchbot(reading),
        DecodedFrame::Mibeacon(MibeaconFrame::Plaintext { objects, .. }) => {
            readings_from_mibeacon(objects)
        }
        DecodedFrame::Mibeacon(MibeaconFrame::Encrypted { .. }) => Vec::new(),
    };
    out.truncate(MAX_READINGS_PER_FRAME);
    out
}

fn fact_from_reading(reading: &SensorReading) -> Option<CapabilityFact> {
    let (schema, index, fact) = match *reading {
        SensorReading::Temperature { celsius } => {
            if !celsius.is_finite() {
                return None;
            }
            (
                BleSchema::Temperature,
                0u8,
                BleFact::Temperature(TemperatureReading {
                    celsius,
                    raw_value: None,
                    unit: None,
                }),
            )
        }
        SensorReading::Humidity { percent } => {
            if !percent.is_finite() {
                return None;
            }
            (
                BleSchema::Humidity,
                0,
                BleFact::Humidity(HumidityReading {
                    percent: percent.clamp(0.0, 100.0),
                }),
            )
        }
        SensorReading::Pressure { hectopascal } => {
            if !hectopascal.is_finite() {
                return None;
            }
            (
                BleSchema::Pressure,
                0,
                BleFact::Pressure(PressureReading { hectopascal }),
            )
        }
        SensorReading::Illuminance { lux } => {
            if !lux.is_finite() || lux < 0.0 {
                return None;
            }
            (
                BleSchema::Illuminance,
                0,
                BleFact::Illuminance(IlluminanceReading { lux }),
            )
        }
        SensorReading::Contact { open } => (
            BleSchema::Contact,
            0,
            BleFact::Contact(ContactReading { open }),
        ),
        SensorReading::Motion { detected } => (
            BleSchema::Motion,
            0,
            BleFact::Motion(MotionReading { detected }),
        ),
        SensorReading::Co2 { ppm } => (BleSchema::Co2, 0, BleFact::Co2(Co2Reading { level: ppm })),
        SensorReading::Battery { percent, low } => {
            let level = f64::from(percent.min(100));
            let low = low.unwrap_or(level <= LOW_BATTERY_PERCENT);
            (
                BleSchema::Battery,
                0,
                BleFact::Battery(BatteryReading { level, low }),
            )
        }
        SensorReading::Button { index, action } => (
            BleSchema::Button,
            index,
            BleFact::Button(ButtonPress {
                action: action.as_str().to_string(),
            }),
        ),
        SensorReading::Moisture { .. }
        | SensorReading::Occupancy { .. }
        | SensorReading::Pm25 { .. }
        | SensorReading::Tvoc { .. }
        | SensorReading::BatteryVoltage { .. }
        | SensorReading::TxPower { .. }
        | SensorReading::MovementCounter { .. }
        | SensorReading::DeviceTypeId { .. } => return None,
    };
    Some(CapabilityFact {
        schema,
        index,
        fact,
    })
}

/// Maps measurements onto the facts this Adapter publishes.
///
/// Readings with no canonical schema, and readings that are not representable in their schema,
/// produce nothing. The result is bounded by [`MAX_READINGS_PER_FRAME`].
pub fn facts_from_readings(readings: &[SensorReading]) -> Vec<CapabilityFact> {
    let mut out = Vec::new();
    for reading in readings {
        if out.len() >= MAX_READINGS_PER_FRAME {
            break;
        }
        if let Some(fact) = fact_from_reading(reading) {
            out.push(fact);
        }
    }
    out
}

/// Turns a device label into a single safe Wrath path segment.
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

fn mac_slug(mac: MacAddress) -> String {
    format!("{FALLBACK_SLUG}-{mac}")
}

/// Path segment of one capability Thing.
///
/// The first button of a device is `button`; later buttons are `button-2`, `button-3` and so on,
/// so a multi-button device needs no extra field in its `button@1` payload.
pub fn capability_segment(schema: BleSchema, index: u8) -> String {
    if schema == BleSchema::Button && index > 0 {
        format!("{}-{}", schema.segment(), index.saturating_add(1))
    } else {
        schema.segment().to_string()
    }
}

/// Everything the shell must do, in order, to realise one reducer step.
#[derive(Debug, Clone, PartialEq)]
pub enum BleEffect {
    /// Mount a Thing at `path`, publishing `schema` and accepting nothing.
    MountThing {
        /// Wrath path to mount.
        path: String,
        /// The one schema the Thing publishes.
        schema: BleSchema,
    },
    /// Publish one normalized fact on the Thing mounted at `path`.
    EmitFact {
        /// Wrath path of the Thing that should publish the fact.
        path: String,
        /// Fact payload.
        fact: BleFact,
    },
}

/// Everything that can move the projection forward.
#[derive(Debug, Clone, PartialEq)]
pub enum BleInput {
    /// One advertisement as a source reported it.
    Advertisement(RawAdvertisement),
    /// A mount failed; stop believing this path is mounted.
    Forget {
        /// Path whose mount failed.
        path: String,
    },
}

/// One tracked device.
#[derive(Debug, Clone, PartialEq)]
pub struct BleDevice {
    /// Device address.
    pub mac: MacAddress,
    /// Format the device was last decoded as.
    pub protocol: Option<BleProtocol>,
    /// Bounded local name the device last advertised, kept for a human reading the state.
    pub label: Option<String>,
    /// Path allocated to this device; never changes once allocated.
    pub path: Option<String>,
    /// Last retransmission token seen.
    pub last_token: Option<DedupToken>,
    /// Capability paths the shell has been asked to mount.
    pub mounted: BTreeSet<String>,
    /// Last stateful reading emitted per capability.
    pub emitted: BTreeMap<(BleSchema, u8), BleFact>,
}

impl BleDevice {
    fn new(mac: MacAddress) -> Self {
        Self {
            mac,
            protocol: None,
            label: None,
            path: None,
            last_token: None,
            mounted: BTreeSet::new(),
            emitted: BTreeMap::new(),
        }
    }
}

/// The whole projection: devices, the paths they own and the counters that explain what was
/// dropped.
#[derive(Debug, Clone, PartialEq)]
pub struct BleState {
    prefix: String,
    dedup_retransmissions: bool,
    devices: BTreeMap<MacAddress, BleDevice>,
    device_paths: BTreeMap<String, MacAddress>,
    capability_paths: BTreeMap<String, (MacAddress, BleSchema, u8)>,
    allocated_paths: BTreeSet<String>,
    dropped_oversized: u64,
    dropped_undecodable: u64,
    dropped_retransmissions: u64,
    dropped_unknown_devices: u64,
    dropped_path_exhausted: u64,
}

impl BleState {
    /// Builds an empty projection owning `prefix`.
    ///
    /// `dedup_retransmissions` decides whether a frame whose token repeats the previous token
    /// from the same device is dropped whole.
    pub fn new(prefix: impl Into<String>, dedup_retransmissions: bool) -> Self {
        let prefix = prefix.into();
        let prefix = prefix.trim_end_matches('/').to_string();
        Self {
            prefix,
            dedup_retransmissions,
            devices: BTreeMap::new(),
            device_paths: BTreeMap::new(),
            capability_paths: BTreeMap::new(),
            allocated_paths: BTreeSet::new(),
            dropped_oversized: 0,
            dropped_undecodable: 0,
            dropped_retransmissions: 0,
            dropped_unknown_devices: 0,
            dropped_path_exhausted: 0,
        }
    }

    /// Returns the owned prefix every path is built under.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Returns whether retransmission deduplication is on.
    pub fn dedup_retransmissions(&self) -> bool {
        self.dedup_retransmissions
    }

    /// Returns every tracked device, ordered by address.
    pub fn devices(&self) -> &BTreeMap<MacAddress, BleDevice> {
        &self.devices
    }

    /// Returns one tracked device.
    pub fn device(&self, mac: &MacAddress) -> Option<&BleDevice> {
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

    /// Returns every capability path and what it publishes, ordered.
    pub fn capability_paths(&self) -> &BTreeMap<String, (MacAddress, BleSchema, u8)> {
        &self.capability_paths
    }

    /// Returns every path ever allocated, ordered.
    pub fn allocated_paths(&self) -> &BTreeSet<String> {
        &self.allocated_paths
    }

    /// Advertisements dropped for exceeding [`MAX_ADV_PAYLOAD_LEN`].
    pub fn dropped_oversized(&self) -> u64 {
        self.dropped_oversized
    }

    /// Advertisements no format claimed.
    pub fn dropped_undecodable(&self) -> u64 {
        self.dropped_undecodable
    }

    /// Advertisements dropped as retransmissions of the previous measurement.
    pub fn dropped_retransmissions(&self) -> u64 {
        self.dropped_retransmissions
    }

    /// Advertisements from an address the bounded device table had no room for.
    pub fn dropped_unknown_devices(&self) -> u64 {
        self.dropped_unknown_devices
    }

    /// Capability paths refused because [`MAX_TOTAL_PATHS`] was reached.
    pub fn dropped_path_exhausted(&self) -> u64 {
        self.dropped_path_exhausted
    }
}

/// Stateful wrapper around [`reduce`] for callers that own one projection.
#[derive(Debug, Clone, PartialEq)]
pub struct BleReducer {
    state: BleState,
}

impl BleReducer {
    /// Builds a reducer over a fresh projection.
    pub fn new(prefix: impl Into<String>, dedup_retransmissions: bool) -> Self {
        Self {
            state: BleState::new(prefix, dedup_retransmissions),
        }
    }

    /// Returns the current projection.
    pub fn state(&self) -> &BleState {
        &self.state
    }

    /// Applies one input and returns the effects it produced.
    pub fn reduce(&mut self, input: BleInput) -> Vec<BleEffect> {
        let (next, effects) = reduce(&self.state, input);
        self.state = next;
        effects
    }
}

/// The pure step: `state` and `input` in, the next state and its effects out.
pub fn reduce(state: &BleState, input: BleInput) -> (BleState, Vec<BleEffect>) {
    let mut next = state.clone();
    let effects = apply(&mut next, input);
    (next, effects)
}

fn apply(state: &mut BleState, input: BleInput) -> Vec<BleEffect> {
    match input {
        BleInput::Advertisement(advertisement) => advertisement_step(state, advertisement),
        BleInput::Forget { path } => forget(state, &path),
    }
}

fn unique_path(state: &BleState, base: &str) -> Option<String> {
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

fn ensure_device_path(
    state: &mut BleState,
    mac: MacAddress,
    label: Option<&str>,
) -> Option<String> {
    if let Some(existing) = state
        .devices
        .get(&mac)
        .and_then(|device| device.path.clone())
    {
        return Some(existing);
    }
    if state.allocated_paths.len() >= MAX_TOTAL_PATHS {
        return None;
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

fn ensure_capability_path(
    state: &mut BleState,
    mac: MacAddress,
    device_path: &str,
    schema: BleSchema,
    index: u8,
) -> Option<String> {
    let candidate = format!("{device_path}/{}", capability_segment(schema, index));
    if state.allocated_paths.contains(&candidate) {
        return Some(candidate);
    }
    if state.allocated_paths.len() >= MAX_TOTAL_PATHS {
        return None;
    }
    state.allocated_paths.insert(candidate.clone());
    state
        .capability_paths
        .insert(candidate.clone(), (mac, schema, index));
    Some(candidate)
}

fn bounded_label(label: Option<&str>) -> Option<String> {
    let text = label?;
    Some(text.chars().take(MAX_LABEL_CHARS).collect())
}

fn advertisement_step(state: &mut BleState, advertisement: RawAdvertisement) -> Vec<BleEffect> {
    if advertisement.payload.len() > MAX_ADV_PAYLOAD_LEN {
        state.dropped_oversized = state.dropped_oversized.saturating_add(1);
        return Vec::new();
    }
    let Some(frame) = decode_advertisement(&advertisement.payload) else {
        state.dropped_undecodable = state.dropped_undecodable.saturating_add(1);
        return Vec::new();
    };

    let mac = advertisement.mac;
    let is_new = !state.devices.contains_key(&mac);
    if is_new && state.devices.len() >= MAX_DEVICES {
        state.dropped_unknown_devices = state.dropped_unknown_devices.saturating_add(1);
        return Vec::new();
    }
    if is_new {
        state.devices.insert(mac, BleDevice::new(mac));
    }

    let label = local_name(&advertisement.payload);
    let Some(device_path) = ensure_device_path(state, mac, label) else {
        state.dropped_path_exhausted = state.dropped_path_exhausted.saturating_add(1);
        return Vec::new();
    };

    let dedup = state.dedup_retransmissions;
    let token = dedup_token(&frame);
    let already_seen = match (dedup, token) {
        (true, Some(token)) => state
            .devices
            .get(&mac)
            .map(|device| device.last_token == Some(token))
            .unwrap_or(false),
        _ => false,
    };
    if already_seen {
        state.dropped_retransmissions = state.dropped_retransmissions.saturating_add(1);
        return Vec::new();
    }

    let protocol = frame.protocol();
    let bounded = bounded_label(label);
    if let Some(device) = state.devices.get_mut(&mac) {
        device.protocol = Some(protocol);
        if bounded.is_some() {
            device.label = bounded;
        }
        if let (true, Some(token)) = (dedup, token) {
            device.last_token = Some(token);
        }
    }

    let readings = readings_from_frame(&frame);
    let capabilities = facts_from_readings(&readings);

    let mut effects = Vec::new();
    for capability in capabilities {
        let Some(path) = ensure_capability_path(
            state,
            mac,
            &device_path,
            capability.schema,
            capability.index,
        ) else {
            state.dropped_path_exhausted = state.dropped_path_exhausted.saturating_add(1);
            continue;
        };
        let Some(device) = state.devices.get_mut(&mac) else {
            continue;
        };
        if !device.mounted.contains(&path) {
            device.mounted.insert(path.clone());
            effects.push(BleEffect::MountThing {
                path: path.clone(),
                schema: capability.schema,
            });
        }
        if let Publication::State(reading) = capability.fact.publication() {
            let key = (capability.schema, capability.index);
            if device.emitted.get(&key) == Some(reading) {
                continue;
            }
            device.emitted.insert(key, reading.clone());
        }
        effects.push(BleEffect::EmitFact {
            path,
            fact: capability.fact,
        });
    }
    effects
}

fn forget(state: &mut BleState, path: &str) -> Vec<BleEffect> {
    // Paths are never freed, only un-mounted: a device that comes back keeps the identity it was
    // first given, and a device that renames itself cannot make the bookkeeping grow.
    if let Some((mac, schema, index)) = state.capability_paths.get(path).copied() {
        if let Some(device) = state.devices.get_mut(&mac) {
            device.mounted.remove(path);
            device.emitted.remove(&(schema, index));
        }
    }
    Vec::new()
}

/// Rebuilds one advertisement from a `ble.advertisement@1` payload.
///
/// Returns `None` for an address that is not twelve hexadecimal digits, for a payload that is
/// not valid hexadecimal, for a payload longer than [`MAX_ADV_PAYLOAD_LEN`] and for an
/// over-long `source` string.
pub fn advertisement_from_bus_payload(
    payload: &BleAdvertisementPayload,
) -> Option<RawAdvertisement> {
    let mac = MacAddress::from_hex(&payload.address)?;
    if let Some(source) = payload.source.as_deref() {
        if source.len() > MAX_SOURCE_NAME_BYTES {
            return None;
        }
    }
    // `decode_hex` already refuses more than twice `MAX_ADV_PAYLOAD_LEN` digits, so the decoded
    // payload is bounded by construction.
    let bytes = decode_hex(&payload.payload_hex)?;
    Some(RawAdvertisement::new(mac, payload.rssi, bytes))
}
