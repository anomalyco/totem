//! Pure SunSpec register decoding: the model chain and the inverter and meter models.
//!
//! SunSpec is a vendor-neutral register map layered on Modbus. This module decodes it from raw
//! holding registers; it never opens a socket and never caches anything, so the same register
//! block always yields the same reading.
//!
//! # The model chain
//!
//! A SunSpec map starts with a two-register signature — `0x5375 0x6E53`, the ASCII text `SunS` —
//! followed by a chain of model blocks. Each block is a model id and a length `L`, followed by `L`
//! data registers, so the next block starts at `header + 2 + L`. The chain ends with model id
//! `0xFFFF`. Walking the chain rather than hard-coding addresses is what makes this work across
//! vendors: SolarEdge, Fronius and SMA all place the inverter model at different addresses, and a
//! firmware update can insert models (nameplate, basic settings, multiple MPPT) in front of it.
//!
//! The base address is **not** part of the standard — 40000, 40001, 0, 1 and 50000 all occur — so
//! it is configuration, not a constant.
//!
//! # Scale factors
//!
//! Integer SunSpec models store a raw integer plus a separate scale-factor register holding a
//! signed power of ten: `value = raw × 10^SF`. Scale factors are **not** static — a device may
//! auto-scale at run time — so the value and its scale factor are always read in the same request
//! and applied together here.
//!
//! # Not-implemented sentinels
//!
//! A point a device does not implement reads a sentinel, and this module turns it into `None`
//! rather than a number:
//!
//! | Type | Sentinel |
//! | --- | --- |
//! | `int16`, `sunssf` | `0x8000` |
//! | `uint16`, `enum16` | `0xFFFF` |
//! | `uint32`, `acc32` | `0xFFFFFFFF` |
//!
//! One deliberate deviation: the specification also lists `0` as the not-implemented value for
//! accumulator types. A zero energy counter is also a perfectly ordinary reading on a fresh
//! installation, and this adapter prefers publishing a real zero over dropping the point, so `0`
//! is treated as a reading and only `0xFFFFFFFF` is treated as absent.
//!
//! # Register offsets
//!
//! Every offset below is **0-based within the model's data block**, i.e. offset `0` is the first
//! register *after* the two-register model header. The tables follow the published SunSpec model
//! definitions for models 101/102/103 (inverter) and 201/202/203/204 (meter), and were
//! cross-checked against SolarEdge's *SunSpec Implementation Technical Note*, whose meter table
//! lists the same points at the same block offsets.
//!
//! # What is verified and what is inferred
//!
//! Verified against two independent public sources: the `SunS` signature and the
//! `header + 2 + L` chain walk; the inverter offsets used here (`A`, `A_SF`, `W`, `W_SF`, `WH`,
//! `WH_SF`, `DCW`, `DCW_SF`, `St`, temperatures and their scale factor); and the meter offsets
//! used here (`A`, `A_SF`, `PhV`/`PPV`, `V_SF`, `Hz`/`Hz_SF`, `W`, `W_SF`, `TotWhExp`,
//! `TotWhImp`, `TotWh_SF`).
//!
//! Inferred, and therefore not relied on: that a given device implements any particular optional
//! point. Every point is optional here and a missing one simply does not appear in the reading.
//!
//! # Sources
//!
//! - SunSpec Alliance information models: <https://sunspec.org/sunspec-information-models/>
//! - SolarEdge, *SunSpec Implementation Technical Note* (inverter and meter register maps):
//!   <https://knowledge-center.solaredge.com/sites/kc/files/sunspec-implementation-technical-note.pdf>
//! - Fronius Datamanager integer inverter register map (models 101/102/103):
//!   <https://www.forum-fronius.pl/wp-content/uploads/asgarosforum/2812/Inverter_register_map.pdf>

use std::fmt;

use crate::modbus::{i16_at, u16_at, u32_at};
use crate::sanitize::decode_register_string;

/// First register of the `SunS` signature.
pub const SUNSPEC_SIGNATURE_HIGH: u16 = 0x5375;

/// Second register of the `SunS` signature.
pub const SUNSPEC_SIGNATURE_LOW: u16 = 0x6E53;

/// Model id that terminates a SunSpec model chain.
pub const MODEL_END: u16 = 0xFFFF;

/// Model id of the common (identity) model.
pub const MODEL_COMMON: u16 = 1;

/// Single-phase integer inverter model.
pub const MODEL_INVERTER_SINGLE: u16 = 101;

/// Split-phase integer inverter model.
pub const MODEL_INVERTER_SPLIT: u16 = 102;

/// Three-phase integer inverter model.
pub const MODEL_INVERTER_THREE: u16 = 103;

/// Single-phase float inverter model.
pub const MODEL_INVERTER_FLOAT_SINGLE: u16 = 111;

/// Split-phase float inverter model.
pub const MODEL_INVERTER_FLOAT_SPLIT: u16 = 112;

/// Three-phase float inverter model.
pub const MODEL_INVERTER_FLOAT_THREE: u16 = 113;

/// Single-phase integer meter model.
pub const MODEL_METER_SINGLE: u16 = 201;

/// Split-phase integer meter model.
pub const MODEL_METER_SPLIT: u16 = 202;

/// Wye-connected three-phase integer meter model.
pub const MODEL_METER_WYE: u16 = 203;

/// Delta-connected three-phase integer meter model.
pub const MODEL_METER_DELTA: u16 = 204;

/// Single-phase float meter model.
pub const MODEL_METER_FLOAT_SINGLE: u16 = 211;

/// Split-phase float meter model.
pub const MODEL_METER_FLOAT_SPLIT: u16 = 212;

/// Wye-connected three-phase float meter model.
pub const MODEL_METER_FLOAT_WYE: u16 = 213;

/// Registers in the data block of models 101, 102 and 103.
pub const INVERTER_DATA_LEN: u16 = 50;

/// Registers in the data block of models 201, 202, 203 and 204.
pub const METER_DATA_LEN: u16 = 105;

/// Registers this adapter needs before it will decode an inverter block.
pub const INVERTER_REQUIRED_REGISTERS: usize = 37;

/// Registers this adapter needs before it will decode a meter block.
pub const METER_REQUIRED_REGISTERS: usize = 53;

/// Registers this adapter needs before it will decode a common block.
pub const COMMON_REQUIRED_REGISTERS: usize = 64;

/// Longest model chain this adapter will walk before giving up.
pub const MAX_MODEL_CHAIN: usize = 32;

/// Largest scale-factor exponent this adapter will apply.
pub const MAX_SCALE_EXPONENT: i16 = 10;

/// Total AC current (`uint16`, `A_SF`).
pub const INVERTER_A: usize = 0;
/// AC current scale factor (`sunssf`).
pub const INVERTER_A_SF: usize = 4;
/// Line voltage phase AB (`uint16`, `V_SF`).
pub const INVERTER_PPVPH_AB: usize = 5;
/// Line voltage phase BC (`uint16`, `V_SF`).
pub const INVERTER_PPVPH_BC: usize = 6;
/// Line voltage phase CA (`uint16`, `V_SF`).
pub const INVERTER_PPVPH_CA: usize = 7;
/// Phase-to-neutral voltage phase A (`uint16`, `V_SF`).
pub const INVERTER_PHVPH_A: usize = 8;
/// Phase-to-neutral voltage phase B (`uint16`, `V_SF`).
pub const INVERTER_PHVPH_B: usize = 9;
/// Phase-to-neutral voltage phase C (`uint16`, `V_SF`).
pub const INVERTER_PHVPH_C: usize = 10;
/// AC voltage scale factor (`sunssf`).
pub const INVERTER_V_SF: usize = 11;
/// AC active power (`int16`, `W_SF`).
pub const INVERTER_W: usize = 12;
/// AC active power scale factor (`sunssf`).
pub const INVERTER_W_SF: usize = 13;
/// Grid frequency (`uint16`, `Hz_SF`).
pub const INVERTER_HZ: usize = 14;
/// Grid frequency scale factor (`sunssf`).
pub const INVERTER_HZ_SF: usize = 15;
/// AC lifetime energy (`acc32`, two registers, `WH_SF`).
pub const INVERTER_WH: usize = 22;
/// AC lifetime energy scale factor (`sunssf`).
pub const INVERTER_WH_SF: usize = 24;
/// Total DC input power (`int16`, `DCW_SF`).
pub const INVERTER_DCW: usize = 29;
/// Total DC input power scale factor (`sunssf`).
pub const INVERTER_DCW_SF: usize = 30;
/// Cabinet temperature (`int16`, `Tmp_SF`).
pub const INVERTER_TMP_CAB: usize = 31;
/// Heat-sink temperature (`int16`, `Tmp_SF`).
pub const INVERTER_TMP_SNK: usize = 32;
/// Transformer temperature (`int16`, `Tmp_SF`).
pub const INVERTER_TMP_TRNS: usize = 33;
/// Other temperature (`int16`, `Tmp_SF`).
pub const INVERTER_TMP_OT: usize = 34;
/// Temperature scale factor (`sunssf`).
pub const INVERTER_TMP_SF: usize = 35;
/// Operating state (`enum16`).
pub const INVERTER_ST: usize = 36;

/// Total AC current (`int16`, `A_SF`).
pub const METER_A: usize = 0;
/// AC current scale factor (`sunssf`).
pub const METER_A_SF: usize = 4;
/// Average line-to-neutral voltage (`int16`, `V_SF`).
pub const METER_PHV: usize = 5;
/// Average line-to-line voltage (`int16`, `V_SF`).
pub const METER_PPV: usize = 9;
/// AC voltage scale factor (`sunssf`).
pub const METER_V_SF: usize = 13;
/// AC frequency (`int16`, `Hz_SF`).
pub const METER_HZ: usize = 14;
/// AC frequency scale factor (`sunssf`).
pub const METER_HZ_SF: usize = 15;
/// Total real power (`int16`, `W_SF`).
pub const METER_W: usize = 16;
/// Real power scale factor (`sunssf`).
pub const METER_W_SF: usize = 20;
/// Average power factor (`int16`, `PF_SF`).
pub const METER_PF: usize = 31;
/// Power factor scale factor (`sunssf`).
pub const METER_PF_SF: usize = 35;
/// Total exported real energy (`acc32`, two registers, `TotWh_SF`).
pub const METER_TOT_WH_EXP: usize = 36;
/// Total imported real energy (`acc32`, two registers, `TotWh_SF`).
pub const METER_TOT_WH_IMP: usize = 44;
/// Real energy scale factor for the exported and imported counters (`sunssf`).
pub const METER_TOT_WH_SF: usize = 52;

/// Common-model manufacturer string: offset and length, in registers.
pub const COMMON_MANUFACTURER: (usize, usize) = (0, 16);
/// Common-model model string: offset and length, in registers.
pub const COMMON_MODEL: (usize, usize) = (16, 16);
/// Common-model firmware version string: offset and length, in registers.
pub const COMMON_VERSION: (usize, usize) = (40, 8);
/// Common-model serial number string: offset and length, in registers.
pub const COMMON_SERIAL: (usize, usize) = (48, 16);

/// Everything that can go wrong walking or decoding a SunSpec map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SunSpecError {
    /// The two registers at the base address were not the `SunS` signature.
    BadSignature {
        /// The registers that were found.
        found: [u16; 2],
    },
    /// A register block was shorter than the model needs.
    ShortBlock {
        /// Registers the decoder needs.
        needed: usize,
        /// Registers that arrived.
        actual: usize,
    },
    /// A model declared a zero-length data block, which would never advance the chain.
    ZeroLengthModel {
        /// The model that declared it.
        model_id: u16,
    },
    /// The chain was longer than [`MAX_MODEL_CHAIN`].
    ChainTooLong {
        /// The limit that was reached.
        limit: usize,
    },
    /// A model block would run past the end of the 16-bit register address space.
    AddressOverflow {
        /// The header address of the block.
        address: u16,
        /// The declared data length.
        length: u16,
    },
    /// The model uses the float encoding, which this adapter does not decode.
    UnsupportedModel {
        /// The model that was found.
        model_id: u16,
    },
}

impl fmt::Display for SunSpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadSignature { found } => write!(
                f,
                "no SunS signature: found 0x{:04X} 0x{:04X}",
                found[0], found[1]
            ),
            Self::ShortBlock { needed, actual } => {
                write!(f, "block needs {needed} registers but {actual} arrived")
            }
            Self::ZeroLengthModel { model_id } => {
                write!(f, "model {model_id} declared a zero-length data block")
            }
            Self::ChainTooLong { limit } => {
                write!(f, "model chain is longer than {limit} blocks")
            }
            Self::AddressOverflow { address, length } => write!(
                f,
                "a {length}-register block at {address} runs past the register address space"
            ),
            Self::UnsupportedModel { model_id } => write!(
                f,
                "model {model_id} uses an encoding this adapter does not decode"
            ),
        }
    }
}

impl std::error::Error for SunSpecError {}

/// A decoded two-register model header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelHeader {
    /// The SunSpec model id.
    pub model_id: u16,
    /// Registers in the data block that follows the header.
    pub length: u16,
}

/// Where one model block lives in the register address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelRef {
    /// The SunSpec model id.
    pub model_id: u16,
    /// Address of the model id register.
    pub header_address: u16,
    /// Address of the first data register, i.e. `header_address + 2`.
    pub data_address: u16,
    /// Registers in the data block.
    pub length: u16,
}

/// Returns `true` when the block opens with the `SunS` signature.
#[must_use]
pub fn is_sunspec_signature(registers: &[u16]) -> bool {
    matches!(
        (u16_at(registers, 0), u16_at(registers, 1)),
        (Some(SUNSPEC_SIGNATURE_HIGH), Some(SUNSPEC_SIGNATURE_LOW))
    )
}

/// Returns `true` for a model id that terminates the chain.
#[must_use]
pub fn is_end_model(model_id: u16) -> bool {
    model_id == MODEL_END
}

/// Returns `true` for an integer inverter model (101, 102, 103).
#[must_use]
pub fn is_inverter_model(model_id: u16) -> bool {
    matches!(
        model_id,
        MODEL_INVERTER_SINGLE | MODEL_INVERTER_SPLIT | MODEL_INVERTER_THREE
    )
}

/// Returns `true` for an integer meter model (201, 202, 203, 204).
#[must_use]
pub fn is_meter_model(model_id: u16) -> bool {
    matches!(
        model_id,
        MODEL_METER_SINGLE | MODEL_METER_SPLIT | MODEL_METER_WYE | MODEL_METER_DELTA
    )
}

/// Returns `true` for a float-encoded model this adapter deliberately does not decode.
#[must_use]
pub fn is_float_model(model_id: u16) -> bool {
    matches!(
        model_id,
        MODEL_INVERTER_FLOAT_SINGLE
            | MODEL_INVERTER_FLOAT_SPLIT
            | MODEL_INVERTER_FLOAT_THREE
            | MODEL_METER_FLOAT_SINGLE
            | MODEL_METER_FLOAT_SPLIT
            | MODEL_METER_FLOAT_WYE
    )
}

/// Decodes a two-register model header.
///
/// # Errors
///
/// [`SunSpecError::ShortBlock`] when fewer than two registers arrived.
pub fn parse_model_header(registers: &[u16]) -> Result<ModelHeader, SunSpecError> {
    let model_id = u16_at(registers, 0).ok_or(SunSpecError::ShortBlock {
        needed: 2,
        actual: registers.len(),
    })?;
    let length = u16_at(registers, 1).ok_or(SunSpecError::ShortBlock {
        needed: 2,
        actual: registers.len(),
    })?;
    Ok(ModelHeader { model_id, length })
}

/// Turns a header plus its address into a [`ModelRef`].
///
/// # Errors
///
/// [`SunSpecError::ZeroLengthModel`] for a zero-length block, and
/// [`SunSpecError::AddressOverflow`] when the block would leave the register address space.
pub fn model_ref(header_address: u16, header: ModelHeader) -> Result<ModelRef, SunSpecError> {
    if header.length == 0 {
        return Err(SunSpecError::ZeroLengthModel {
            model_id: header.model_id,
        });
    }
    let data_address = header_address
        .checked_add(2)
        .ok_or(SunSpecError::AddressOverflow {
            address: header_address,
            length: header.length,
        })?;
    // The last data register is `data_address + length - 1`, which must still be addressable.
    if u32::from(data_address) + u32::from(header.length) > u32::from(u16::MAX) + 1 {
        return Err(SunSpecError::AddressOverflow {
            address: header_address,
            length: header.length,
        });
    }
    Ok(ModelRef {
        model_id: header.model_id,
        header_address,
        data_address,
        length: header.length,
    })
}

/// The address of the model block that follows `model`.
///
/// # Errors
///
/// [`SunSpecError::AddressOverflow`] when the next header would leave the address space.
pub fn next_header_address(model: &ModelRef) -> Result<u16, SunSpecError> {
    model
        .data_address
        .checked_add(model.length)
        .ok_or(SunSpecError::AddressOverflow {
            address: model.header_address,
            length: model.length,
        })
}

/// Reads a scale factor, treating the `0x8000` sentinel as absent.
#[must_use]
pub fn scale_exponent(registers: &[u16], index: usize) -> Option<i16> {
    i16_at(registers, index).filter(|raw| *raw != i16::MIN)
}

/// Applies `raw × 10^exponent`, refusing an absent or absurd exponent.
///
/// Returns `None` when the scale factor is missing or outside `±`[`MAX_SCALE_EXPONENT`], and
/// when the scaled value is not finite. A missing scale factor means the point is not usable
/// rather than that the block is wrong, so this is a value, not an error.
#[must_use]
pub fn apply_scale(raw: f64, exponent: Option<i16>) -> Option<f64> {
    let exponent = exponent?;
    if exponent.abs() > MAX_SCALE_EXPONENT {
        return None;
    }
    // A negative exponent divides rather than multiplying by an inexact reciprocal: `5423 / 10`
    // rounds once and lands exactly on `542.3`, whereas `5423 * 10^-1` rounds twice.
    let scaled = if exponent < 0 {
        raw / 10f64.powi(i32::from(-exponent))
    } else {
        raw * 10f64.powi(i32::from(exponent))
    };
    if scaled.is_finite() {
        Some(scaled)
    } else {
        None
    }
}

/// Reads an unsigned 16-bit point with its scale factor, treating `0xFFFF` as absent.
#[must_use]
pub fn read_u16_scaled(registers: &[u16], value: usize, scale: usize) -> Option<f64> {
    let raw = u16_at(registers, value).filter(|value| *value != u16::MAX)?;
    apply_scale(f64::from(raw), scale_exponent(registers, scale))
}

/// Reads a signed 16-bit point with its scale factor, treating `0x8000` as absent.
#[must_use]
pub fn read_i16_scaled(registers: &[u16], value: usize, scale: usize) -> Option<f64> {
    let raw = i16_at(registers, value).filter(|value| *value != i16::MIN)?;
    apply_scale(f64::from(raw), scale_exponent(registers, scale))
}

/// Reads an unsigned 32-bit accumulator with its scale factor, treating `0xFFFFFFFF` as absent.
#[must_use]
pub fn read_u32_scaled(registers: &[u16], value: usize, scale: usize) -> Option<f64> {
    let raw = u32_at(registers, value).filter(|value| *value != u32::MAX)?;
    apply_scale(f64::from(raw), scale_exponent(registers, scale))
}

/// Reads the first implemented point from an ordered list of candidates.
fn first_scaled(
    registers: &[u16],
    candidates: &[usize],
    scale: usize,
    signed: bool,
) -> Option<f64> {
    candidates.iter().find_map(|index| {
        if signed {
            read_i16_scaled(registers, *index, scale)
        } else {
            read_u16_scaled(registers, *index, scale)
        }
    })
}

/// One decoded inverter block (models 101, 102 and 103).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct InverterReading {
    /// AC active power in watts.
    pub ac_power_w: Option<f64>,
    /// AC lifetime energy in watt-hours.
    pub ac_energy_wh: Option<f64>,
    /// Total AC current in amperes.
    pub ac_current_a: Option<f64>,
    /// AC voltage in volts, from whichever voltage point the device implements.
    pub ac_voltage_v: Option<f64>,
    /// Total DC input power in watts.
    pub dc_power_w: Option<f64>,
    /// Grid frequency in hertz.
    pub frequency_hz: Option<f64>,
    /// Temperature in degrees Celsius, from whichever temperature point the device implements.
    pub temperature_c: Option<f64>,
    /// Raw operating-state enumeration.
    pub operating_state: Option<u16>,
}

/// Decodes an inverter data block.
///
/// # Errors
///
/// [`SunSpecError::ShortBlock`] when the block is shorter than
/// [`INVERTER_REQUIRED_REGISTERS`].
pub fn decode_inverter(registers: &[u16]) -> Result<InverterReading, SunSpecError> {
    if registers.len() < INVERTER_REQUIRED_REGISTERS {
        return Err(SunSpecError::ShortBlock {
            needed: INVERTER_REQUIRED_REGISTERS,
            actual: registers.len(),
        });
    }

    Ok(InverterReading {
        ac_power_w: read_i16_scaled(registers, INVERTER_W, INVERTER_W_SF),
        ac_energy_wh: read_u32_scaled(registers, INVERTER_WH, INVERTER_WH_SF),
        ac_current_a: read_u16_scaled(registers, INVERTER_A, INVERTER_A_SF),
        ac_voltage_v: first_scaled(
            registers,
            &[
                INVERTER_PPVPH_AB,
                INVERTER_PHVPH_A,
                INVERTER_PPVPH_BC,
                INVERTER_PPVPH_CA,
                INVERTER_PHVPH_B,
                INVERTER_PHVPH_C,
            ],
            INVERTER_V_SF,
            false,
        ),
        dc_power_w: read_i16_scaled(registers, INVERTER_DCW, INVERTER_DCW_SF),
        frequency_hz: read_u16_scaled(registers, INVERTER_HZ, INVERTER_HZ_SF),
        temperature_c: first_scaled(
            registers,
            &[
                INVERTER_TMP_SNK,
                INVERTER_TMP_CAB,
                INVERTER_TMP_OT,
                INVERTER_TMP_TRNS,
            ],
            INVERTER_TMP_SF,
            true,
        ),
        operating_state: u16_at(registers, INVERTER_ST).filter(|raw| *raw != u16::MAX),
    })
}

/// One decoded meter block (models 201, 202, 203 and 204).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct MeterReading {
    /// Total real power in watts. Positive means import unless the meter is wired as a
    /// production meter.
    pub real_power_w: Option<f64>,
    /// Total imported real energy in watt-hours.
    pub energy_imported_wh: Option<f64>,
    /// Total exported real energy in watt-hours.
    pub energy_exported_wh: Option<f64>,
    /// Total AC current in amperes.
    pub current_a: Option<f64>,
    /// AC voltage in volts, from whichever voltage point the device implements.
    pub voltage_v: Option<f64>,
    /// AC frequency in hertz.
    pub frequency_hz: Option<f64>,
    /// Average power factor, as a percentage.
    pub power_factor: Option<f64>,
}

/// Decodes a meter data block.
///
/// # Errors
///
/// [`SunSpecError::ShortBlock`] when the block is shorter than [`METER_REQUIRED_REGISTERS`].
pub fn decode_meter(registers: &[u16]) -> Result<MeterReading, SunSpecError> {
    if registers.len() < METER_REQUIRED_REGISTERS {
        return Err(SunSpecError::ShortBlock {
            needed: METER_REQUIRED_REGISTERS,
            actual: registers.len(),
        });
    }

    Ok(MeterReading {
        real_power_w: read_i16_scaled(registers, METER_W, METER_W_SF),
        energy_imported_wh: read_u32_scaled(registers, METER_TOT_WH_IMP, METER_TOT_WH_SF),
        energy_exported_wh: read_u32_scaled(registers, METER_TOT_WH_EXP, METER_TOT_WH_SF),
        current_a: read_i16_scaled(registers, METER_A, METER_A_SF),
        voltage_v: first_scaled(registers, &[METER_PHV, METER_PPV], METER_V_SF, true),
        frequency_hz: read_i16_scaled(registers, METER_HZ, METER_HZ_SF),
        power_factor: read_i16_scaled(registers, METER_PF, METER_PF_SF),
    })
}

/// Identity strings from the common model, sanitized for display only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommonIdentity {
    /// Manufacturer name.
    pub manufacturer: Option<String>,
    /// Model name.
    pub model: Option<String>,
    /// Firmware version.
    pub version: Option<String>,
    /// Serial number.
    pub serial: Option<String>,
}

/// Decodes the common model (id `1`).
///
/// # Errors
///
/// [`SunSpecError::ShortBlock`] when the block is shorter than
/// [`COMMON_REQUIRED_REGISTERS`].
pub fn decode_common(registers: &[u16]) -> Result<CommonIdentity, SunSpecError> {
    if registers.len() < COMMON_REQUIRED_REGISTERS {
        return Err(SunSpecError::ShortBlock {
            needed: COMMON_REQUIRED_REGISTERS,
            actual: registers.len(),
        });
    }
    Ok(CommonIdentity {
        manufacturer: decode_register_string(
            registers,
            COMMON_MANUFACTURER.0,
            COMMON_MANUFACTURER.1,
        ),
        model: decode_register_string(registers, COMMON_MODEL.0, COMMON_MODEL.1),
        version: decode_register_string(registers, COMMON_VERSION.0, COMMON_VERSION.1),
        serial: decode_register_string(registers, COMMON_SERIAL.0, COMMON_SERIAL.1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds an inverter data block with the points this adapter reads.
    fn inverter_block() -> Vec<u16> {
        let mut registers = vec![0u16; usize::from(INVERTER_DATA_LEN)];
        registers[INVERTER_A] = 1_234; // 12.34 A at A_SF = -2
        registers[INVERTER_A_SF] = (-2i16) as u16;
        registers[INVERTER_PPVPH_AB] = 2_305; // 230.5 V at V_SF = -1
        registers[INVERTER_V_SF] = (-1i16) as u16;
        registers[INVERTER_W] = 5_423; // 542.3 W at W_SF = -1
        registers[INVERTER_W_SF] = (-1i16) as u16;
        registers[INVERTER_HZ] = 5_000; // 50.00 Hz at Hz_SF = -2
        registers[INVERTER_HZ_SF] = (-2i16) as u16;
        registers[INVERTER_WH] = 0x0012; // 0x0012D687 = 1_234_567 Wh at WH_SF = 0
        registers[INVERTER_WH + 1] = 0xD687;
        registers[INVERTER_WH_SF] = 0;
        registers[INVERTER_DCW] = 5_600; // 5600 W at DCW_SF = 0
        registers[INVERTER_DCW_SF] = 0;
        registers[INVERTER_TMP_SNK] = 4_250; // 42.50 C at Tmp_SF = -2
        registers[INVERTER_TMP_SF] = (-2i16) as u16;
        registers[INVERTER_ST] = 4; // MPPT
        registers
    }

    /// Builds a meter data block with the points this adapter reads.
    fn meter_block() -> Vec<u16> {
        let mut registers = vec![0u16; usize::from(METER_DATA_LEN)];
        registers[METER_A] = 1_000; // 10.00 A at A_SF = -2
        registers[METER_A_SF] = (-2i16) as u16;
        registers[METER_PHV] = 2_300; // 230.0 V at V_SF = -1
        registers[METER_V_SF] = (-1i16) as u16;
        registers[METER_HZ] = 5_000; // 50.00 Hz at Hz_SF = -2
        registers[METER_HZ_SF] = (-2i16) as u16;
        registers[METER_W] = (-1_250i16) as u16; // -125.0 W at W_SF = -1
        registers[METER_W_SF] = (-1i16) as u16;
        registers[METER_PF] = 9_900; // 99.00 % at PF_SF = -2
        registers[METER_PF_SF] = (-2i16) as u16;
        registers[METER_TOT_WH_EXP] = 0x0000;
        registers[METER_TOT_WH_EXP + 1] = 2_000; // 2 000 raw units at TotWh_SF = 3
        registers[METER_TOT_WH_IMP] = 0x0000;
        registers[METER_TOT_WH_IMP + 1] = 5_000; // 5 000 raw units at TotWh_SF = 3
        registers[METER_TOT_WH_SF] = 3;
        registers
    }

    #[test]
    fn recognises_the_signature() {
        assert!(is_sunspec_signature(&[
            SUNSPEC_SIGNATURE_HIGH,
            SUNSPEC_SIGNATURE_LOW
        ]));
        assert!(is_sunspec_signature(&[
            SUNSPEC_SIGNATURE_HIGH,
            SUNSPEC_SIGNATURE_LOW,
            1,
            66
        ]));
        assert!(!is_sunspec_signature(&[0, 0]));
        assert!(!is_sunspec_signature(&[SUNSPEC_SIGNATURE_HIGH]));
        assert!(!is_sunspec_signature(&[]));
    }

    #[test]
    fn walks_the_model_chain_by_header_and_length() {
        let header = parse_model_header(&[MODEL_COMMON, 66]).expect("a header");
        let common = model_ref(40_002, header).expect("a model reference");
        assert_eq!(common.data_address, 40_004);
        assert_eq!(common.length, 66);
        assert_eq!(next_header_address(&common), Ok(40_070));

        let inverter = model_ref(
            40_070,
            parse_model_header(&[MODEL_INVERTER_THREE, INVERTER_DATA_LEN]).expect("a header"),
        )
        .expect("a model reference");
        assert_eq!(inverter.data_address, 40_072);
        assert_eq!(next_header_address(&inverter), Ok(40_122));

        assert!(is_end_model(MODEL_END));
        assert!(!is_end_model(MODEL_COMMON));
    }

    #[test]
    fn refuses_a_broken_chain() {
        assert_eq!(
            parse_model_header(&[MODEL_COMMON]),
            Err(SunSpecError::ShortBlock {
                needed: 2,
                actual: 1
            })
        );
        assert_eq!(
            model_ref(
                0,
                ModelHeader {
                    model_id: 1,
                    length: 0
                }
            ),
            Err(SunSpecError::ZeroLengthModel { model_id: 1 })
        );
        assert_eq!(
            model_ref(
                u16::MAX - 1,
                ModelHeader {
                    model_id: 1,
                    length: 66
                }
            ),
            Err(SunSpecError::AddressOverflow {
                address: u16::MAX - 1,
                length: 66
            })
        );
        assert!(next_header_address(&ModelRef {
            model_id: 1,
            header_address: u16::MAX - 3,
            data_address: u16::MAX - 1,
            length: 4,
        })
        .is_err());
    }

    #[test]
    fn decodes_an_inverter_block_with_scale_factors() {
        let reading = decode_inverter(&inverter_block()).expect("a reading");
        assert_eq!(reading.ac_power_w, Some(542.3));
        assert_eq!(reading.ac_current_a, Some(12.34));
        assert_eq!(reading.ac_voltage_v, Some(230.5));
        assert_eq!(reading.frequency_hz, Some(50.0));
        assert_eq!(reading.ac_energy_wh, Some(1_234_567.0));
        assert_eq!(reading.dc_power_w, Some(5_600.0));
        assert_eq!(reading.temperature_c, Some(42.5));
        assert_eq!(reading.operating_state, Some(4));
    }

    #[test]
    fn decodes_a_meter_block_with_scale_factors() {
        let reading = decode_meter(&meter_block()).expect("a reading");
        assert_eq!(reading.real_power_w, Some(-125.0));
        assert_eq!(reading.current_a, Some(10.0));
        assert_eq!(reading.voltage_v, Some(230.0));
        assert_eq!(reading.frequency_hz, Some(50.0));
        assert_eq!(reading.power_factor, Some(99.0));
        // TotWh_SF = 3 means the counters are already in kWh.
        assert_eq!(reading.energy_exported_wh, Some(2_000_000.0));
        assert_eq!(reading.energy_imported_wh, Some(5_000_000.0));
    }

    #[test]
    fn not_implemented_points_become_absent() {
        let mut registers = inverter_block();
        registers[INVERTER_W] = 0x8000; // int16 sentinel
        registers[INVERTER_A] = 0xFFFF; // uint16 sentinel
        registers[INVERTER_WH] = 0xFFFF;
        registers[INVERTER_WH + 1] = 0xFFFF; // acc32 sentinel
        registers[INVERTER_W_SF] = 0x8000; // sunssf sentinel
        registers[INVERTER_ST] = 0xFFFF;
        registers[INVERTER_TMP_SNK] = 0x8000;
        registers[INVERTER_TMP_CAB] = 0x8000;
        registers[INVERTER_TMP_OT] = 0x8000;
        registers[INVERTER_TMP_TRNS] = 0x8000;

        let reading = decode_inverter(&registers).expect("a reading");
        assert_eq!(reading.ac_power_w, None);
        assert_eq!(reading.ac_current_a, None);
        assert_eq!(reading.ac_energy_wh, None);
        assert_eq!(reading.temperature_c, None);
        assert_eq!(reading.operating_state, None);
    }

    #[test]
    fn a_zero_accumulator_is_a_reading_not_a_sentinel() {
        let mut registers = inverter_block();
        registers[INVERTER_WH] = 0;
        registers[INVERTER_WH + 1] = 0;
        let reading = decode_inverter(&registers).expect("a reading");
        assert_eq!(reading.ac_energy_wh, Some(0.0));
    }

    #[test]
    fn an_absurd_scale_factor_is_refused() {
        let mut registers = inverter_block();
        registers[INVERTER_W_SF] = 100i16 as u16;
        assert_eq!(
            decode_inverter(&registers).expect("a reading").ac_power_w,
            None
        );
        assert_eq!(apply_scale(1.0, Some(MAX_SCALE_EXPONENT + 1)), None);
        assert_eq!(apply_scale(1.0, None), None);
        assert_eq!(apply_scale(2.0, Some(2)), Some(200.0));
        assert_eq!(apply_scale(2.0, Some(-1)), Some(0.2));
    }

    #[test]
    fn refuses_a_short_block() {
        assert_eq!(
            decode_inverter(&[0u16; INVERTER_REQUIRED_REGISTERS - 1]),
            Err(SunSpecError::ShortBlock {
                needed: INVERTER_REQUIRED_REGISTERS,
                actual: INVERTER_REQUIRED_REGISTERS - 1
            })
        );
        assert_eq!(
            decode_meter(&[0u16; METER_REQUIRED_REGISTERS - 1]),
            Err(SunSpecError::ShortBlock {
                needed: METER_REQUIRED_REGISTERS,
                actual: METER_REQUIRED_REGISTERS - 1
            })
        );
        assert_eq!(
            decode_common(&[0u16; COMMON_REQUIRED_REGISTERS - 1]),
            Err(SunSpecError::ShortBlock {
                needed: COMMON_REQUIRED_REGISTERS,
                actual: COMMON_REQUIRED_REGISTERS - 1
            })
        );
    }

    #[test]
    fn decodes_common_identity_strings() {
        let mut registers = vec![0u16; COMMON_REQUIRED_REGISTERS];
        let write = |registers: &mut Vec<u16>, start: usize, text: &str| {
            for (index, pair) in text.as_bytes().chunks(2).enumerate() {
                let high = u16::from(pair[0]);
                let low = u16::from(*pair.get(1).unwrap_or(&0));
                registers[start + index] = (high << 8) | low;
            }
        };
        write(&mut registers, COMMON_MANUFACTURER.0, "SolarEdge");
        write(&mut registers, COMMON_MODEL.0, "SE5000H");
        write(&mut registers, COMMON_VERSION.0, "4.20.36");
        write(&mut registers, COMMON_SERIAL.0, "7F1234ABC");

        let identity = decode_common(&registers).expect("an identity");
        assert_eq!(identity.manufacturer.as_deref(), Some("SolarEdge"));
        assert_eq!(identity.model.as_deref(), Some("SE5000H"));
        assert_eq!(identity.version.as_deref(), Some("4.20.36"));
        assert_eq!(identity.serial.as_deref(), Some("7F1234ABC"));
    }

    #[test]
    fn classifies_model_ids() {
        assert!(is_inverter_model(101));
        assert!(is_inverter_model(103));
        assert!(!is_inverter_model(111));
        assert!(is_meter_model(201));
        assert!(is_meter_model(204));
        assert!(!is_meter_model(211));
        assert!(is_float_model(111));
        assert!(is_float_model(213));
        assert!(!is_float_model(103));
    }
}
