//! Adaptive Lighting: a pure circadian colour-temperature curve plus clean-room HAP
//! TLV8 codecs for the three Adaptive Lighting characteristics.
//!
//! Everything in this module is a pure function or a pure reducer: no clock, no I/O, no
//! interior mutability. The I/O shell (`server.rs`) only feeds it Wrath events and hands
//! the encoded bytes to Apple Home.
//!
//! # The three HAP characteristics
//!
//! | Short UUID | Characteristic | Format | Perms |
//! | --- | --- | --- | --- |
//! | `144` | `Supported Characteristic Value Transition Configuration` | `tlv8` | `pr` |
//! | `143` | `Characteristic Value Transition Control` | `tlv8` | `pr`, `pw` |
//! | `24B` | `Characteristic Value Active Transition Count` | `uint8` | `pr`, `ev` |
//!
//! The UUIDs and permissions were cross-checked against Apple's HAP specification
//! (<https://developer.apple.com/homekit/specification/>) and the public characteristic
//! table published with HAP-NodeJS
//! (<https://github.com/homebridge/HAP-NodeJS/blob/latest/src/lib/definitions/CharacteristicDefinitions.ts>).
//!
//! # What is verified and what is inferred
//!
//! The *outer* TLV8 shapes below (one `Supported Transition Configuration` item; one
//! `Read Current` / `Update` control item; one `Value Transition Configuration` item;
//! one `Value Configuration Status` response item) and the numeric tags are the ones
//! Apple controllers exchange. Several **inner** tag meanings are not documented in the
//! public specification: HAP-NodeJS itself annotates them as `"assumption"`,
//! `"uncertain"` or `"unknown"`. Those tags are implemented here with the meaning
//! observed on the wire and every one of them is marked `INFERRED` in the code, so a
//! future spec revision can be reconciled without guessing which parts were certain.
//!
//! Sources: HAP R2 specification, Chapter 9 (characteristics) and Chapter 12 (TLV8) —
//! <https://developer.apple.com/homekit/specification/>; observed tag values from
//! <https://github.com/homebridge/HAP-NodeJS/blob/latest/src/lib/controller/AdaptiveLightingController.ts>.

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};

use crate::tlv8::{TlvError, TlvList};

/// Lowest HAP `ColorTemperature` value in mireds (HAP R2 Section 9.9).
pub const MIN_MIREDS: u16 = 140;
/// Highest HAP `ColorTemperature` value in mireds (HAP R2 Section 9.9).
pub const MAX_MIREDS: u16 = 500;

// ---------------------------------------------------------------------------
// Circadian curve
// ---------------------------------------------------------------------------

/// A smooth circadian colour-temperature curve driven by the sun's elevation.
///
/// The curve has three anchors and interpolates between them with a smoothstep, so a
/// lamp follows the day without a visible step at sunrise or sunset:
///
/// * at or below [`CircadianCurve::night_elevation_deg`] (default `-6.0`, civil twilight)
///   the light sits at [`CircadianCurve::night_kelvin`] (default `2000 K`);
/// * at [`CircadianCurve::horizon_elevation_deg`] (default `0.0`) it sits at
///   [`CircadianCurve::sunset_kelvin`] (default `2700 K`);
/// * at or above [`CircadianCurve::day_elevation_deg`] (default `45.0`) it sits at
///   [`CircadianCurve::day_kelvin`] (default `5500 K`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CircadianCurve {
    /// Colour temperature used at night, in kelvin.
    pub night_kelvin: f64,
    /// Colour temperature used at the horizon (sunrise / sunset), in kelvin.
    pub sunset_kelvin: f64,
    /// Colour temperature used at high sun, in kelvin.
    pub day_kelvin: f64,
    /// Elevation at or below which the curve is pinned to `night_kelvin`.
    pub night_elevation_deg: f64,
    /// Elevation at which the curve passes through `sunset_kelvin`.
    pub horizon_elevation_deg: f64,
    /// Elevation at or above which the curve is pinned to `day_kelvin`.
    pub day_elevation_deg: f64,
}

impl Default for CircadianCurve {
    fn default() -> Self {
        Self {
            night_kelvin: 2000.0,
            sunset_kelvin: 2700.0,
            day_kelvin: 5500.0,
            night_elevation_deg: -6.0,
            horizon_elevation_deg: 0.0,
            day_elevation_deg: 45.0,
        }
    }
}

/// Smoothstep on `t` clamped to `0..=1`: `3t² - 2t³`, monotone with zero slope at both ends.
fn smoothstep(t: f64) -> f64 {
    let t = t.clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

impl CircadianCurve {
    /// Colour temperature for a sun elevation, in kelvin, ignoring brightness.
    ///
    /// Total: any finite elevation is accepted; a non-finite elevation is treated as
    /// night, because an unusable sensor reading must never push a lamp to daylight
    /// white.
    pub fn kelvin_at_elevation(&self, elevation_deg: f64) -> f64 {
        if !elevation_deg.is_finite() {
            return self.night_kelvin;
        }
        if elevation_deg <= self.night_elevation_deg {
            return self.night_kelvin;
        }
        if elevation_deg >= self.day_elevation_deg {
            return self.day_kelvin;
        }
        if elevation_deg <= self.horizon_elevation_deg {
            let span = (self.horizon_elevation_deg - self.night_elevation_deg).max(f64::EPSILON);
            let t = (elevation_deg - self.night_elevation_deg) / span;
            return lerp(self.night_kelvin, self.sunset_kelvin, smoothstep(t));
        }
        let span = (self.day_elevation_deg - self.horizon_elevation_deg).max(f64::EPSILON);
        let t = (elevation_deg - self.horizon_elevation_deg) / span;
        lerp(self.sunset_kelvin, self.day_kelvin, smoothstep(t))
    }

    /// Colour temperature for a sun elevation **and** a brightness, in kelvin.
    ///
    /// Brightness is a normalized `0.0..=1.0` fraction. A dimmed light is pulled toward
    /// `night_kelvin`, because a cool white at low output reads as harsh and is the
    /// classic complaint Adaptive Lighting exists to remove. `None` means "brightness
    /// unknown" and applies no bias. A brightness outside `0..=1` is clamped.
    ///
    /// The rule is monotone in both arguments: brighter never warms, higher sun never
    /// cools.
    pub fn kelvin_for(&self, elevation_deg: f64, brightness: Option<f64>) -> f64 {
        let target = self.kelvin_at_elevation(elevation_deg);
        let Some(brightness) = brightness else {
            return target;
        };
        if !brightness.is_finite() {
            return target;
        }
        let b = brightness.clamp(0.0, 1.0);
        // At brightness 0 the lamp is at night colour; at 1 it is exactly on the curve.
        lerp(self.night_kelvin, target, smoothstep(b))
    }

    /// HAP `ColorTemperature` value in mireds for an elevation and brightness, clamped to
    /// the HAP range `140..=500` (HAP R2 Section 9.9).
    pub fn mireds_for(&self, elevation_deg: f64, brightness: Option<f64>) -> u16 {
        kelvin_to_mireds(self.kelvin_for(elevation_deg, brightness))
    }

    /// Builds a transition-curve entry list for a day, as an owner adapter or the HAP
    /// `Characteristic Value Transition Control` codec would publish it.
    ///
    /// `samples` are `(offset_ms, elevation_deg, brightness)` triples in ascending offset
    /// order; the returned entries carry the mireds value the curve produces at each
    /// sample. This is a pure projection: the same samples always produce the same curve.
    pub fn transition_entries(
        &self,
        samples: &[(u32, f64, Option<f64>)],
    ) -> Vec<TransitionCurveEntry> {
        samples
            .iter()
            .map(|(offset_ms, elevation_deg, brightness)| TransitionCurveEntry {
                adjustment_factor: 1.0,
                value: f64::from(self.mireds_for(*elevation_deg, *brightness)),
                transition_offset_ms: *offset_ms,
                duration_ms: None,
            })
            .collect()
    }
}

fn lerp(from: f64, to: f64, t: f64) -> f64 {
    from + (to - from) * t
}

/// Converts kelvin to HAP mireds, clamped to `140..=500`.
///
/// A non-positive or non-finite kelvin value is not convertible and returns
/// [`MAX_MIREDS`], the warmest HAP value, so an unusable reading can never push a lamp
/// to daylight white.
pub fn kelvin_to_mireds(kelvin: f64) -> u16 {
    if !kelvin.is_finite() || kelvin <= 0.0 {
        return MAX_MIREDS;
    }
    let mireds = (1_000_000.0 / kelvin).round();
    mireds.clamp(f64::from(MIN_MIREDS), f64::from(MAX_MIREDS)) as u16
}

/// Converts HAP mireds to kelvin. Total: any finite input produces a positive kelvin.
pub fn mireds_to_kelvin(mireds: f64) -> f64 {
    if !mireds.is_finite() || mireds <= 0.0 {
        return 1_000_000.0 / f64::from(MIN_MIREDS);
    }
    1_000_000.0 / mireds
}

// ---------------------------------------------------------------------------
// Manual-override detection (pure reducer)
// ---------------------------------------------------------------------------

/// Why the bridge believes a lamp is no longer following the curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideDecision {
    /// The observed value is on the curve within tolerance.
    Following,
    /// The observed value deviates from the curve: someone set the lamp by hand.
    ManualOverride {
        /// What the curve asked for, in mireds.
        expected_mireds: u16,
        /// What the lamp reported, in mireds.
        observed_mireds: u16,
    },
}

/// Decides whether an observed colour temperature is a manual override.
///
/// `tolerance_mireds` is the absolute deviation the curve is allowed to show before the
/// lamp is considered hand-set; a lamp that fades along the curve is never exactly on it.
pub fn detect_manual_override(
    expected_mireds: u16,
    observed_mireds: u16,
    tolerance_mireds: u16,
) -> OverrideDecision {
    let delta = expected_mireds.abs_diff(observed_mireds);
    if delta <= tolerance_mireds {
        OverrideDecision::Following
    } else {
        OverrideDecision::ManualOverride {
            expected_mireds,
            observed_mireds,
        }
    }
}

use std::num::NonZeroU8;

/// What the Adaptive Lighting state machine knows at one instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdaptiveLightingState {
    Disabled { manual_override: bool },
    Active { active_transition_count: NonZeroU8 },
}

impl Default for AdaptiveLightingState {
    fn default() -> Self {
        Self::Disabled {
            manual_override: false,
        }
    }
}

impl AdaptiveLightingState {
    pub fn enabled(self) -> bool {
        matches!(self, Self::Active { .. })
    }
    pub fn manual_override(self) -> bool {
        matches!(
            self,
            Self::Disabled {
                manual_override: true
            }
        )
    }
    /// Mirrored onto HAP characteristic 24B.
    pub fn active_transition_count(self) -> u8 {
        match self {
            Self::Disabled { .. } => 0,
            Self::Active {
                active_transition_count,
            } => active_transition_count.get(),
        }
    }
}

/// Events the Adaptive Lighting reducer understands.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AdaptiveLightingEvent {
    /// A controller wrote `Characteristic Value Transition Control` with an update.
    ControllerEnabled,
    /// A controller wrote `Characteristic Value Transition Control` with a read, or
    /// cleared the transition.
    ControllerDisabled,
    /// The owner reported the lamp's actual colour temperature.
    OwnerReported {
        /// What the lamp reported, in mireds.
        observed_mireds: u16,
        /// What the curve asked for at that moment, in mireds.
        expected_mireds: u16,
        /// Allowed deviation, in mireds.
        tolerance_mireds: u16,
    },
}

/// Pure reducer: `(state, event) -> state`.
///
/// A manual override disables the transition and drops the active-transition count to
/// zero, which is exactly what Apple Home expects: the Home app stops showing
/// "Adaptive Lighting" on a lamp someone has just set by hand. Enabling it again from
/// the controller clears the override.
pub fn reduce(state: &AdaptiveLightingState, event: AdaptiveLightingEvent) -> AdaptiveLightingState {
    match event {
        AdaptiveLightingEvent::ControllerEnabled => AdaptiveLightingState::Active {
            active_transition_count: NonZeroU8::MIN,
        },
        AdaptiveLightingEvent::ControllerDisabled => AdaptiveLightingState::Disabled {
            manual_override: state.manual_override(),
        },
        AdaptiveLightingEvent::OwnerReported {
            observed_mireds,
            expected_mireds,
            tolerance_mireds,
        } => match detect_manual_override(expected_mireds, observed_mireds, tolerance_mireds) {
            OverrideDecision::Following => *state,
            OverrideDecision::ManualOverride { .. } => AdaptiveLightingState::Disabled {
                manual_override: true,
            },
        },
    }
}

// ---------------------------------------------------------------------------
// TLV8 codecs
// ---------------------------------------------------------------------------

/// TLV8 tag values used by the Adaptive Lighting characteristics.
///
/// Every constant below is a **tag number**, not an opinion about semantics: the tags
/// marked `INFERRED` have no public specification text, only observed traffic.
pub mod tlv {
    /// Outer item of `144`: one supported transition configuration.
    pub const SUPPORTED_TRANSITION_CONFIGURATION: u8 = 0x01;
    /// Inner item: the IID of the characteristic the transition drives.
    pub const CHARACTERISTIC_IID: u8 = 0x01;
    /// Inner item: which characteristic kind is transitioned.
    pub const TRANSITION_TYPE: u8 = 0x02;

    /// Control item: read the currently active transition configuration.
    pub const READ_CURRENT_VALUE_TRANSITION_CONFIGURATION: u8 = 0x01;
    /// Control item: install / replace a transition configuration.
    pub const UPDATE_VALUE_TRANSITION_CONFIGURATION: u8 = 0x02;

    /// Item of an update control: the configuration being installed.
    pub const VALUE_TRANSITION_CONFIGURATION: u8 = 0x01;
    /// Item of a read control: the characteristic to read.
    pub const READ_CHARACTERISTIC_IID: u8 = 0x01;

    /// Item of a value transition configuration: its parameters.
    pub const TRANSITION_PARAMETERS: u8 = 0x02;
    /// Item of a value transition configuration. INFERRED: observed always as `1`.
    pub const UNKNOWN_3: u8 = 0x03;
    /// Item of a value transition configuration. INFERRED: not yet observed from any
    /// controller, reserved here so an unknown tag is never silently dropped.
    pub const UNKNOWN_4: u8 = 0x04;
    /// Item of a value transition configuration: the curve.
    pub const TRANSITION_CURVE_CONFIGURATION: u8 = 0x05;
    /// Item of a value transition configuration: how often the lamp is updated, ms.
    pub const UPDATE_INTERVAL: u8 = 0x06;
    /// Item of a value transition configuration. INFERRED: not yet observed.
    pub const UNKNOWN_7: u8 = 0x07;
    /// Item of a value transition configuration: notify threshold, ms.
    pub const NOTIFY_INTERVAL_THRESHOLD: u8 = 0x08;

    /// Item of the transition parameters: 16-byte transition id.
    pub const TRANSITION_ID: u8 = 0x01;
    /// Item of the transition parameters: start time, ms since 2001-01-01.
    pub const START_TIME: u8 = 0x02;
    /// Item of the transition parameters. INFERRED: 8 bytes, constant per controller.
    pub const PARAMETERS_UNKNOWN_3: u8 = 0x03;

    /// Item of the curve configuration: one curve entry (repeated).
    pub const TRANSITION_ENTRY: u8 = 0x01;
    /// Item of the curve configuration: IID of the brightness characteristic used to
    /// scale the curve.
    pub const ADJUSTMENT_CHARACTERISTIC_IID: u8 = 0x02;
    /// Item of the curve configuration: min / max adjustment multiplier.
    pub const ADJUSTMENT_MULTIPLIER_RANGE: u8 = 0x03;

    /// Item of a curve entry: brightness adjustment factor.
    pub const ADJUSTMENT_FACTOR: u8 = 0x01;
    /// Item of a curve entry: the value to transition to.
    pub const VALUE: u8 = 0x02;
    /// Item of a curve entry: ms since the previous entry.
    pub const TRANSITION_OFFSET: u8 = 0x03;
    /// Item of a curve entry: ms the previous value is held before interpolating.
    pub const DURATION: u8 = 0x04;

    /// Item of the control read response: one status record.
    pub const VALUE_CONFIGURATION_STATUS: u8 = 0x01;
    /// Item of a status record: ms since the transition started.
    pub const TIME_SINCE_START: u8 = 0x03;

    /// Item of the adjustment multiplier range: minimum multiplier.
    pub const MINIMUM_ADJUSTMENT_MULTIPLIER: u8 = 0x01;
    /// Item of the adjustment multiplier range: maximum multiplier.
    pub const MAXIMUM_ADJUSTMENT_MULTIPLIER: u8 = 0x02;

    /// Which characteristic kind a transition drives.
    ///
    /// INFERRED: the numeric values are the ones Apple controllers send; the public
    /// specification names the characteristic kinds but not their encoding.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[repr(u8)]
    pub enum TransitionType {
        /// A `Brightness` transition.
        Brightness = 1,
        /// A `ColorTemperature` transition.
        ColorTemperature = 2,
    }

    impl TransitionType {
        /// Parses a transition type byte, returning `None` for an unknown value.
        pub fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                1 => Some(Self::Brightness),
                2 => Some(Self::ColorTemperature),
                _ => None,
            }
        }

        /// Returns the wire byte.
        pub fn as_u8(self) -> u8 {
            self as u8
        }
    }
}

/// One supported transition configuration, the payload of `144`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupportedTransitionConfiguration {
    /// IID of the characteristic this transition drives.
    pub characteristic_iid: u64,
    /// Which characteristic kind is transitioned.
    pub transition_type: tlv::TransitionType,
}

impl SupportedTransitionConfiguration {
    /// Encodes to TLV8 wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut inner = TlvList::new();
        inner.push(tlv::CHARACTERISTIC_IID, encode_u64(self.characteristic_iid));
        inner.push_u8(tlv::TRANSITION_TYPE, self.transition_type.as_u8());

        let mut outer = TlvList::new();
        outer.push(tlv::SUPPORTED_TRANSITION_CONFIGURATION, inner.encode());
        outer.encode()
    }

    /// Decodes TLV8 wire bytes, returning `None` when the payload is not a supported
    /// transition configuration.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let outer = TlvList::decode(bytes).ok()?;
        let inner_bytes = outer.get(tlv::SUPPORTED_TRANSITION_CONFIGURATION)?;
        let inner = TlvList::decode(inner_bytes).ok()?;
        let characteristic_iid = decode_u64(inner.get(tlv::CHARACTERISTIC_IID)?)?;
        let transition_type = tlv::TransitionType::from_u8(inner.get_u8(tlv::TRANSITION_TYPE).ok()??)?;
        Some(Self {
            characteristic_iid,
            transition_type,
        })
    }
}

/// Parameters of one transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionParameters {
    /// 16-byte transition identifier.
    pub transition_id: [u8; 16],
    /// Start time in milliseconds since 2001-01-01T00:00:00Z.
    pub start_time_ms: Option<u64>,
    /// INFERRED: 8 opaque bytes Apple controllers repeat across writes.
    pub unknown_3: Option<[u8; 8]>,
}

/// One entry of a transition curve.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TransitionCurveEntry {
    /// Brightness adjustment factor applied to this entry.
    pub adjustment_factor: f64,
    /// The value (mireds for a colour-temperature transition) to move to.
    pub value: f64,
    /// Milliseconds since the previous entry.
    pub transition_offset_ms: u32,
    /// Milliseconds the previous value is held before interpolating.
    pub duration_ms: Option<u32>,
}

/// A whole transition curve.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TransitionCurveConfiguration {
    /// Curve entries, in order.
    pub entries: Vec<TransitionCurveEntry>,
    /// IID of the brightness characteristic used to scale the curve.
    pub adjustment_characteristic_iid: Option<u64>,
    /// Inclusive `(min, max)` brightness adjustment multiplier.
    pub adjustment_multiplier_range: Option<(u16, u16)>,
}

/// A transition configuration a controller installs through `143`.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueTransitionConfiguration {
    /// IID of the characteristic being transitioned.
    pub characteristic_iid: u64,
    /// Transition parameters, when present.
    pub transition_parameters: Option<TransitionParameters>,
    /// The curve, when present.
    pub curve: Option<TransitionCurveConfiguration>,
    /// How often the accessory should update the value, in milliseconds.
    pub update_interval_ms: Option<u16>,
    /// Threshold above which the accessory must notify, in milliseconds.
    pub notify_interval_threshold_ms: Option<u32>,
}

/// What a controller writes to `143`.
#[derive(Debug, Clone, PartialEq)]
pub enum TransitionControl {
    /// Read the currently active transition configuration.
    ReadCurrent {
        /// IID of the characteristic to read.
        characteristic_iid: u64,
    },
    /// Install a transition configuration.
    Update(Box<ValueTransitionConfiguration>),
}

/// What an accessory answers a `ReadCurrent` with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueTransitionStatus {
    /// IID of the transitioned characteristic.
    pub characteristic_iid: u64,
    /// Parameters of the active transition, when one is active.
    pub transition_parameters: Option<TransitionParameters>,
    /// Milliseconds since the transition started.
    pub time_since_start_ms: Option<u32>,
}

impl TransitionControl {
    /// Encodes to TLV8 wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut outer = TlvList::new();
        match self {
            Self::ReadCurrent { characteristic_iid } => {
                let mut inner = TlvList::new();
                inner.push(tlv::READ_CHARACTERISTIC_IID, encode_u64(*characteristic_iid));
                outer.push(
                    tlv::READ_CURRENT_VALUE_TRANSITION_CONFIGURATION,
                    inner.encode(),
                );
            }
            Self::Update(configuration) => {
                outer.push(
                    tlv::UPDATE_VALUE_TRANSITION_CONFIGURATION,
                    configuration.encode(),
                );
            }
        }
        outer.encode()
    }

    /// Decodes TLV8 wire bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let outer = TlvList::decode(bytes).ok()?;
        if let Some(inner_bytes) = outer.get(tlv::READ_CURRENT_VALUE_TRANSITION_CONFIGURATION) {
            let inner = TlvList::decode(inner_bytes).ok()?;
            let characteristic_iid = decode_u64(inner.get(tlv::READ_CHARACTERISTIC_IID)?)?;
            return Some(Self::ReadCurrent { characteristic_iid });
        }
        let update = outer.get(tlv::UPDATE_VALUE_TRANSITION_CONFIGURATION)?;
        let configuration = ValueTransitionConfiguration::decode(update)?;
        Some(Self::Update(Box::new(configuration)))
    }
}

impl ValueTransitionConfiguration {
    /// Encodes to TLV8 wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut list = TlvList::new();
        list.push(tlv::CHARACTERISTIC_IID, encode_u64(self.characteristic_iid));
        if let Some(params) = &self.transition_parameters {
            list.push(tlv::TRANSITION_PARAMETERS, params.encode());
        }
        if let Some(curve) = &self.curve {
            list.push(tlv::TRANSITION_CURVE_CONFIGURATION, curve.encode());
        }
        if let Some(interval) = self.update_interval_ms {
            list.push(tlv::UPDATE_INTERVAL, interval.to_le_bytes().to_vec());
        }
        if let Some(threshold) = self.notify_interval_threshold_ms {
            list.push(
                tlv::NOTIFY_INTERVAL_THRESHOLD,
                threshold.to_le_bytes().to_vec(),
            );
        }
        list.encode()
    }

    /// Decodes TLV8 wire bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let list = TlvList::decode(bytes).ok()?;
        let characteristic_iid = decode_u64(list.get(tlv::CHARACTERISTIC_IID)?)?;
        // A malformed update must never be interpreted as a removal.
        let transition_parameters = match list.get(tlv::TRANSITION_PARAMETERS) {
            Some(bytes) => Some(TransitionParameters::decode(bytes)?),
            None => None,
        };
        let curve = match list.get(tlv::TRANSITION_CURVE_CONFIGURATION) {
            Some(bytes) => Some(TransitionCurveConfiguration::decode(bytes)?),
            None => None,
        };
        let update_interval_ms = list.get(tlv::UPDATE_INTERVAL).and_then(decode_u16);
        let notify_interval_threshold_ms = list
            .get(tlv::NOTIFY_INTERVAL_THRESHOLD)
            .and_then(decode_u32);
        Some(Self {
            characteristic_iid,
            transition_parameters,
            curve,
            update_interval_ms,
            notify_interval_threshold_ms,
        })
    }
}

impl TransitionParameters {
    /// Encodes to TLV8 wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut list = TlvList::new();
        list.push(tlv::TRANSITION_ID, self.transition_id.to_vec());
        if let Some(start) = self.start_time_ms {
            list.push(tlv::START_TIME, start.to_le_bytes().to_vec());
        }
        if let Some(unknown) = self.unknown_3 {
            list.push(tlv::PARAMETERS_UNKNOWN_3, unknown.to_vec());
        }
        list.encode()
    }

    /// Decodes TLV8 wire bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let list = TlvList::decode(bytes).ok()?;
        let id = list.get(tlv::TRANSITION_ID)?;
        if id.len() != 16 {
            return None;
        }
        let mut transition_id = [0u8; 16];
        transition_id.copy_from_slice(id);
        let start_time_ms = list.get(tlv::START_TIME).and_then(decode_u64);
        let unknown_3 = list.get(tlv::PARAMETERS_UNKNOWN_3).and_then(|bytes| {
            if bytes.len() == 8 {
                let mut out = [0u8; 8];
                out.copy_from_slice(bytes);
                Some(out)
            } else {
                None
            }
        });
        Some(Self {
            transition_id,
            start_time_ms,
            unknown_3,
        })
    }
}

impl TransitionCurveConfiguration {
    /// Encodes to TLV8 wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut list = TlvList::new();
        for entry in &self.entries {
            list.push(tlv::TRANSITION_ENTRY, entry.encode());
        }
        if let Some(iid) = self.adjustment_characteristic_iid {
            list.push(tlv::ADJUSTMENT_CHARACTERISTIC_IID, encode_u64(iid));
        }
        if let Some((min, max)) = self.adjustment_multiplier_range {
            let mut range = TlvList::new();
            range.push(
                tlv::MINIMUM_ADJUSTMENT_MULTIPLIER,
                min.to_le_bytes().to_vec(),
            );
            range.push(
                tlv::MAXIMUM_ADJUSTMENT_MULTIPLIER,
                max.to_le_bytes().to_vec(),
            );
            list.push(tlv::ADJUSTMENT_MULTIPLIER_RANGE, range.encode());
        }
        list.encode()
    }

    /// Decodes TLV8 wire bytes, including the repeated `Transition Entry` items.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let items = crate::tlv8::decode(bytes).ok()?;
        let mut entries = Vec::new();
        let mut adjustment_characteristic_iid = None;
        let mut adjustment_multiplier_range = None;
        for item in items {
            match item.tag {
                tlv::TRANSITION_ENTRY => {
                    if let Some(entry) = TransitionCurveEntry::decode(&item.value) {
                        entries.push(entry);
                    }
                }
                tlv::ADJUSTMENT_CHARACTERISTIC_IID => {
                    adjustment_characteristic_iid = decode_u64(&item.value);
                }
                tlv::ADJUSTMENT_MULTIPLIER_RANGE => {
                    let range = TlvList::decode(&item.value).ok();
                    adjustment_multiplier_range = range.and_then(|list| {
                        let min = decode_u16(list.get(tlv::MINIMUM_ADJUSTMENT_MULTIPLIER)?)?;
                        let max = decode_u16(list.get(tlv::MAXIMUM_ADJUSTMENT_MULTIPLIER)?)?;
                        Some((min, max))
                    });
                }
                _ => {}
            }
        }
        Some(Self {
            entries,
            adjustment_characteristic_iid,
            adjustment_multiplier_range,
        })
    }
}

impl TransitionCurveEntry {
    /// Encodes to TLV8 wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut list = TlvList::new();
        list.push(
            tlv::ADJUSTMENT_FACTOR,
            (self.adjustment_factor as f32).to_le_bytes().to_vec(),
        );
        list.push(tlv::VALUE, (self.value as f32).to_le_bytes().to_vec());
        list.push(
            tlv::TRANSITION_OFFSET,
            self.transition_offset_ms.to_le_bytes().to_vec(),
        );
        if let Some(duration) = self.duration_ms {
            list.push(tlv::DURATION, duration.to_le_bytes().to_vec());
        }
        list.encode()
    }

    /// Decodes TLV8 wire bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let list = TlvList::decode(bytes).ok()?;
        Some(Self {
            adjustment_factor: decode_f32(list.get(tlv::ADJUSTMENT_FACTOR)?)?,
            value: decode_f32(list.get(tlv::VALUE)?)?,
            transition_offset_ms: decode_u32(list.get(tlv::TRANSITION_OFFSET)?)?,
            duration_ms: list.get(tlv::DURATION).and_then(decode_u32),
        })
    }
}

impl ValueTransitionStatus {
    /// Encodes to TLV8 wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut inner = TlvList::new();
        inner.push(tlv::CHARACTERISTIC_IID, encode_u64(self.characteristic_iid));
        if let Some(params) = &self.transition_parameters {
            inner.push(tlv::TRANSITION_PARAMETERS, params.encode());
        }
        if let Some(since) = self.time_since_start_ms {
            inner.push(tlv::TIME_SINCE_START, since.to_le_bytes().to_vec());
        }
        let mut outer = TlvList::new();
        outer.push(tlv::VALUE_CONFIGURATION_STATUS, inner.encode());
        outer.encode()
    }

    /// Decodes TLV8 wire bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let outer = TlvList::decode(bytes).ok()?;
        let inner = TlvList::decode(outer.get(tlv::VALUE_CONFIGURATION_STATUS)?).ok()?;
        Some(Self {
            characteristic_iid: decode_u64(inner.get(tlv::CHARACTERISTIC_IID)?)?,
            transition_parameters: inner
                .get(tlv::TRANSITION_PARAMETERS)
                .and_then(TransitionParameters::decode),
            time_since_start_ms: inner.get(tlv::TIME_SINCE_START).and_then(decode_u32),
        })
    }
}

// ---------------------------------------------------------------------------
// HAP JSON value helpers
// ---------------------------------------------------------------------------

/// Base64 value of `144` for a `ColorTemperature` characteristic at `characteristic_iid`.
pub fn supported_configuration_value(characteristic_iid: u64) -> Value {
    json!(BASE64_STANDARD.encode(
        SupportedTransitionConfiguration {
            characteristic_iid,
            transition_type: tlv::TransitionType::ColorTemperature,
        }
        .encode()
    ))
}

/// Base64 value of `143` when no transition is active: an empty TLV8 payload.
pub fn idle_control_value() -> Value {
    json!(BASE64_STANDARD.encode(Vec::<u8>::new()))
}

/// Value of `24B` when no transition is active.
pub fn idle_active_transition_count() -> Value {
    json!(0)
}

/// Decodes a HAP JSON `tlv8` write on `143`.
///
/// HAP carries `tlv8` values as Base64 strings, so a non-string or non-Base64 value is
/// rejected rather than guessed.
pub fn decode_control_write(value: &Value) -> Option<TransitionControl> {
    let encoded = value.as_str()?;
    let bytes = BASE64_STANDARD.decode(encoded.trim()).ok()?;
    TransitionControl::decode(&bytes)
}

/// Encodes a read response for `143` as a Base64 HAP JSON value.
pub fn encode_status_value(status: &ValueTransitionStatus) -> Value {
    json!(BASE64_STANDARD.encode(status.encode()))
}

// ---------------------------------------------------------------------------
// Little-endian scalar helpers (HAP TLV8 numeric payloads are little-endian)
// ---------------------------------------------------------------------------

fn encode_u64(value: u64) -> Vec<u8> {
    // HAP IIDs are 64-bit on the wire but always fit in 32 bits in practice; the full
    // 8-byte little-endian form is what controllers send and accept.
    value.to_le_bytes().to_vec()
}

fn decode_u64(bytes: &[u8]) -> Option<u64> {
    match bytes.len() {
        1 => Some(u64::from(bytes[0])),
        2 => Some(u64::from(u16::from_le_bytes([bytes[0], bytes[1]]))),
        4 => Some(u64::from(u32::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        8 => Some(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])),
        _ => None,
    }
}

fn decode_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.len() != 4 {
        return None;
    }
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn decode_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 2 {
        return None;
    }
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn decode_f32(bytes: &[u8]) -> Option<f64> {
    if bytes.len() != 4 {
        return None;
    }
    let value = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if value.is_finite() {
        Some(f64::from(value))
    } else {
        None
    }
}

/// Errors this module can surface while decoding a controller payload.
pub type AdaptiveLightingError = TlvError;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curve_hits_its_three_anchors() {
        let curve = CircadianCurve::default();
        assert_eq!(curve.kelvin_at_elevation(-90.0), 2000.0);
        assert_eq!(curve.kelvin_at_elevation(-6.0), 2000.0);
        assert_eq!(curve.kelvin_at_elevation(0.0), 2700.0);
        assert_eq!(curve.kelvin_at_elevation(45.0), 5500.0);
        assert_eq!(curve.kelvin_at_elevation(90.0), 5500.0);
        // A non-finite reading fails closed to night.
        assert_eq!(curve.kelvin_at_elevation(f64::NAN), 2000.0);
    }

    #[test]
    fn curve_is_monotone_in_elevation() {
        let curve = CircadianCurve::default();
        let mut previous = f64::MIN;
        for step in -90..=90 {
            let kelvin = curve.kelvin_at_elevation(f64::from(step));
            assert!(
                kelvin >= previous - f64::EPSILON,
                "curve must never cool as the sun rises: {step} -> {kelvin}"
            );
            previous = kelvin;
        }
    }

    #[test]
    fn dimming_warms_the_light_monotonically() {
        let curve = CircadianCurve::default();
        let noon = 45.0;
        let full = curve.kelvin_for(noon, Some(1.0));
        let half = curve.kelvin_for(noon, Some(0.5));
        let off = curve.kelvin_for(noon, Some(0.0));
        assert_eq!(full, 5500.0);
        assert!(half < full && half > off, "{off} < {half} < {full}");
        assert_eq!(off, 2000.0);

        // Unknown brightness applies no bias; out-of-range brightness is clamped.
        assert_eq!(curve.kelvin_for(noon, None), 5500.0);
        assert_eq!(curve.kelvin_for(noon, Some(7.0)), 5500.0);
        assert_eq!(curve.kelvin_for(noon, Some(-3.0)), 2000.0);
    }

    #[test]
    fn mireds_stay_inside_the_hap_range() {
        let curve = CircadianCurve::default();
        assert_eq!(curve.mireds_for(45.0, None), 182, "5500 K is 182 mireds");
        assert_eq!(curve.mireds_for(-90.0, None), 500, "2000 K is 500 mireds");
        for elevation in [-90.0, -6.0, 0.0, 12.5, 45.0, 90.0] {
            let mireds = curve.mireds_for(elevation, Some(0.4));
            assert!(
                (MIN_MIREDS..=MAX_MIREDS).contains(&mireds),
                "{elevation} produced {mireds}"
            );
        }
        assert_eq!(kelvin_to_mireds(0.0), MAX_MIREDS);
        assert_eq!(kelvin_to_mireds(f64::NAN), MAX_MIREDS);
        assert_eq!(kelvin_to_mireds(1_000_000.0), MIN_MIREDS);
        assert!((mireds_to_kelvin(200.0) - 5000.0).abs() < 1e-9);
    }

    #[test]
    fn transition_entries_project_samples_onto_the_curve() {
        let curve = CircadianCurve::default();
        let entries = curve.transition_entries(&[
            (0, -10.0, None),
            (3_600_000, 0.0, None),
            (7_200_000, 45.0, Some(1.0)),
        ]);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].value, 500.0);
        assert_eq!(entries[1].value, 370.0);
        assert_eq!(entries[2].value, 182.0);
        assert_eq!(entries[1].transition_offset_ms, 3_600_000);
    }

    #[test]
    fn manual_override_is_detected_outside_tolerance() {
        assert_eq!(
            detect_manual_override(370, 372, 5),
            OverrideDecision::Following
        );
        assert_eq!(
            detect_manual_override(370, 380, 5),
            OverrideDecision::ManualOverride {
                expected_mireds: 370,
                observed_mireds: 380
            }
        );
        // A zero tolerance still accepts an exact match.
        assert_eq!(
            detect_manual_override(370, 370, 0),
            OverrideDecision::Following
        );
    }

    #[test]
    fn reducer_tracks_enable_disable_and_override() {
        let mut state = AdaptiveLightingState::default();
        state = reduce(&state, AdaptiveLightingEvent::ControllerEnabled);
        assert!(state.enabled());
        assert_eq!(state.active_transition_count(), 1);

        // On-curve reports leave the state untouched.
        let same = reduce(
            &state,
            AdaptiveLightingEvent::OwnerReported {
                observed_mireds: 370,
                expected_mireds: 372,
                tolerance_mireds: 5,
            },
        );
        assert_eq!(same, state);

        // A hand-set lamp stops the transition.
        let overridden = reduce(
            &state,
            AdaptiveLightingEvent::OwnerReported {
                observed_mireds: 200,
                expected_mireds: 370,
                tolerance_mireds: 5,
            },
        );
        assert!(!overridden.enabled());
        assert!(overridden.manual_override());
        assert_eq!(overridden.active_transition_count(), 0);

        // Re-enabling from the controller clears the override.
        let reenabled = reduce(&overridden, AdaptiveLightingEvent::ControllerEnabled);
        assert!(reenabled.enabled() && !reenabled.manual_override());
        assert_eq!(reenabled.active_transition_count(), 1);

        let disabled = reduce(&reenabled, AdaptiveLightingEvent::ControllerDisabled);
        assert!(!disabled.enabled());
        assert_eq!(disabled.active_transition_count(), 0);
    }

    #[test]
    fn supported_configuration_round_trips() {
        let config = SupportedTransitionConfiguration {
            characteristic_iid: 42,
            transition_type: tlv::TransitionType::ColorTemperature,
        };
        let wire = config.encode();
        assert_eq!(SupportedTransitionConfiguration::decode(&wire), Some(config));

        let value = supported_configuration_value(42);
        let decoded = BASE64_STANDARD
            .decode(value.as_str().unwrap())
            .expect("base64 value");
        assert_eq!(
            SupportedTransitionConfiguration::decode(&decoded),
            Some(config)
        );
    }

    #[test]
    fn read_control_round_trips() {
        let control = TransitionControl::ReadCurrent {
            characteristic_iid: 7,
        };
        let wire = control.encode();
        assert_eq!(TransitionControl::decode(&wire), Some(control));
    }

    #[test]
    fn update_control_round_trips_with_a_curve() {
        let control = TransitionControl::Update(Box::new(ValueTransitionConfiguration {
            characteristic_iid: 12,
            transition_parameters: Some(TransitionParameters {
                transition_id: [7u8; 16],
                start_time_ms: Some(1_000),
                unknown_3: Some([9u8; 8]),
            }),
            curve: Some(TransitionCurveConfiguration {
                entries: vec![
                    TransitionCurveEntry {
                        adjustment_factor: 1.0,
                        value: 500.0,
                        transition_offset_ms: 0,
                        duration_ms: None,
                    },
                    TransitionCurveEntry {
                        adjustment_factor: 0.5,
                        value: 182.0,
                        transition_offset_ms: 3_600_000,
                        duration_ms: Some(250),
                    },
                ],
                adjustment_characteristic_iid: Some(11),
                adjustment_multiplier_range: Some((10, 100)),
            }),
            update_interval_ms: Some(500),
            notify_interval_threshold_ms: Some(60_000),
        }));
        let wire = control.encode();
        let decoded = TransitionControl::decode(&wire).expect("decodes");
        assert_eq!(decoded, control);
    }

    #[test]
    fn status_response_round_trips() {
        let status = ValueTransitionStatus {
            characteristic_iid: 12,
            transition_parameters: Some(TransitionParameters {
                transition_id: [1u8; 16],
                start_time_ms: None,
                unknown_3: None,
            }),
            time_since_start_ms: Some(4_000),
        };
        let wire = status.encode();
        assert_eq!(ValueTransitionStatus::decode(&wire), Some(status));
        let value = encode_status_value(&status);
        assert!(value.as_str().is_some());
    }

    #[test]
    fn malformed_curve_cannot_disable_a_zone() {
        let mut list = TlvList::new();
        list.push(tlv::CHARACTERISTIC_IID, vec![1]);
        list.push(tlv::TRANSITION_CURVE_CONFIGURATION, vec![0xff]);
        assert!(ValueTransitionConfiguration::decode(&list.encode()).is_none());
    }

    #[test]
    fn decoding_rejects_garbage_without_panicking() {
        assert_eq!(SupportedTransitionConfiguration::decode(&[]), None);
        assert_eq!(TransitionControl::decode(&[0x01, 0x01, 0x00]), None);
        assert_eq!(TransitionCurveEntry::decode(&[0x02, 0x01, 0x00]), None);
        assert_eq!(ValueTransitionStatus::decode(&[0xFF, 0x00]), None);
        assert_eq!(decode_control_write(&json!(42)), None);
        assert_eq!(decode_control_write(&json!("not base64!!")), None);
        // An empty TLV8 payload is not a control.
        assert_eq!(decode_control_write(&json!("")), None);
    }

    #[test]
    fn idle_values_are_stable() {
        assert_eq!(idle_active_transition_count(), json!(0));
        assert_eq!(idle_control_value(), json!(""));
        // The empty control value decodes to no control at all, which is what an idle
        // characteristic must report.
        assert_eq!(decode_control_write(&idle_control_value()), None);
    }

    #[test]
    fn scalar_helpers_are_total() {
        assert_eq!(decode_u64(&[1]), Some(1));
        assert_eq!(decode_u64(&[1, 0]), Some(1));
        assert_eq!(decode_u64(&[1, 0, 0, 0]), Some(1));
        assert_eq!(decode_u64(&[1, 0, 0, 0, 0, 0, 0, 0]), Some(1));
        assert_eq!(decode_u64(&[1, 2, 3]), None);
        assert_eq!(decode_u32(&[1, 2, 3]), None);
        assert_eq!(decode_u16(&[1]), None);
        assert_eq!(decode_f32(&[0, 0, 0, 0]), Some(0.0));
        assert_eq!(decode_f32(&[0, 0, 0, 0, 0]), None);
    }
}
