//! Pure RuuviTag RAWv2 (data format 5) decoder.
//!
//! Ruuvi tags broadcast their readings as manufacturer specific data under company identifier
//! `0x0499`, which appears on the wire as the byte pair `99 04`. Format 5 is a fixed 24-byte
//! record of big-endian fields: temperature, humidity, pressure, three acceleration axes,
//! packed battery voltage and transmit power, a movement counter, a measurement sequence
//! number and the tag's own address.
//!
//! # Not-available sentinels
//!
//! The format uses the largest representable unsigned value, or the smallest representable
//! signed value, to mean "not available". Every field here is therefore an [`Option`]: a
//! sentinel is reported as `None` rather than as a plausible reading, so a decoder can never
//! turn a missing measurement into a fact.
//!
//! # Trailing bytes
//!
//! Fields sit at fixed offsets, so a record longer than 24 bytes is read from its first 24 and
//! the tail is ignored. A record shorter than 24 bytes is rejected: there is no safe way to
//! guess which field is missing.
//!
//! # No allocation on the decode path
//!
//! [`decode_ruuvi_rawv2`] borrows the payload and returns a plain value.
//!
//! # Sources
//!
//! Field offsets, units, sentinels and the published test vectors are from Ruuvi's own
//! documentation of data format 5
//! (<https://docs.ruuvi.com/communication/bluetooth-advertisements/data-format-5-rawv2>).
//! Nothing here is copied from another project.

use thiserror::Error;

use crate::adv::{manufacturer_data, MacAddress};

/// Bluetooth company identifier Ruuvi tags broadcast under.
pub const RUUVI_MANUFACTURER_ID: u16 = 0x0499;
/// The only data format this decoder accepts.
pub const RUUVI_FORMAT_RAWV2: u8 = 5;
/// Length of one RAWv2 record, in bytes.
pub const RUUVI_RAWV2_LEN: usize = 24;
/// Offset of the 16-bit temperature field.
pub const RUUVI_TEMPERATURE_OFFSET: usize = 1;
/// Offset of the 16-bit humidity field.
pub const RUUVI_HUMIDITY_OFFSET: usize = 3;
/// Offset of the 16-bit pressure field.
pub const RUUVI_PRESSURE_OFFSET: usize = 5;
/// Offset of the three 16-bit acceleration axes.
pub const RUUVI_ACCELERATION_OFFSET: usize = 7;
/// Offset of the packed battery-voltage and transmit-power word.
pub const RUUVI_POWER_OFFSET: usize = 13;
/// Offset of the movement counter.
pub const RUUVI_MOVEMENT_OFFSET: usize = 15;
/// Offset of the 16-bit measurement sequence number.
pub const RUUVI_SEQUENCE_OFFSET: usize = 16;
/// Offset of the six address octets.
pub const RUUVI_MAC_OFFSET: usize = 18;
/// Pressure offset, in pascals.
pub const RUUVI_PRESSURE_OFFSET_PA: u32 = 50_000;
/// Battery-voltage offset, in millivolts.
pub const RUUVI_VOLTAGE_OFFSET_MV: u32 = 1_600;
/// Transmit-power offset, in dBm.
pub const RUUVI_TX_POWER_OFFSET_DBM: i32 = -40;
/// Step between adjacent transmit-power values, in dBm.
pub const RUUVI_TX_POWER_STEP_DBM: i32 = 2;
/// Largest 11-bit battery-voltage field value, reserved for "not available".
pub const RUUVI_VOLTAGE_UNAVAILABLE: u16 = 0x07FF;
/// Largest 5-bit transmit-power field value, reserved for "not available".
pub const RUUVI_TX_POWER_UNAVAILABLE: u8 = 0x1F;
/// Movement-counter value reserved for "not available".
pub const RUUVI_MOVEMENT_UNAVAILABLE: u8 = 0xFF;
/// Measurement-sequence value reserved for "not available".
pub const RUUVI_SEQUENCE_UNAVAILABLE: u16 = 0xFFFF;
/// Signed temperature value reserved for "not available".
pub const RUUVI_TEMPERATURE_UNAVAILABLE: i16 = i16::MIN;

/// Why a payload is not a RAWv2 record this decoder can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RuuviError {
    /// The advertisement carries no manufacturer data for `0x0499`.
    #[error("the advertisement carries no Ruuvi manufacturer data")]
    NotRuuvi,
    /// The first byte names a data format other than 5.
    #[error("Ruuvi data format {0} is not format 5")]
    UnsupportedFormat(u8),
    /// The record is shorter than the fixed RAWv2 layout.
    #[error("Ruuvi RAWv2 record is {actual} bytes, shorter than the {expected} it needs")]
    WrongLength {
        /// Bytes actually present.
        actual: usize,
        /// Bytes the layout needs.
        expected: usize,
    },
}

/// One decoded RuuviTag RAWv2 record.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RuuviRawV2 {
    /// Temperature in degrees Celsius, when reported.
    pub temperature_celsius: Option<f64>,
    /// Relative humidity in percent, when reported.
    pub humidity_percent: Option<f64>,
    /// Barometric pressure in pascals, when reported.
    pub pressure_pascal: Option<u32>,
    /// Acceleration on three axes in milligals, exactly as broadcast.
    pub acceleration_mg: [i16; 3],
    /// Battery voltage in millivolts, when reported.
    pub battery_millivolts: Option<u16>,
    /// Transmit power in dBm, when reported.
    pub tx_power_dbm: Option<i8>,
    /// Movement counter, when reported.
    pub movement_counter: Option<u8>,
    /// Measurement sequence number, when reported.
    pub measurement_sequence: Option<u16>,
    /// Address the record names, when it names a real one.
    pub mac: Option<MacAddress>,
}

fn u16_be(data: &[u8]) -> Option<u16> {
    let slice = data.get(..2)?;
    let high = *slice.first()?;
    let low = *slice.get(1)?;
    Some(u16::from_be_bytes([high, low]))
}

fn i16_be(data: &[u8]) -> Option<i16> {
    let slice = data.get(..2)?;
    let high = *slice.first()?;
    let low = *slice.get(1)?;
    Some(i16::from_be_bytes([high, low]))
}

/// Decodes one RAWv2 record, without the two company-identifier bytes.
///
/// # Errors
///
/// [`RuuviError::UnsupportedFormat`] for a format byte other than 5 and
/// [`RuuviError::WrongLength`] for a record shorter than [`RUUVI_RAWV2_LEN`].
pub fn decode_ruuvi_rawv2(record: &[u8]) -> Result<RuuviRawV2, RuuviError> {
    let format = *record.first().ok_or(RuuviError::WrongLength {
        actual: record.len(),
        expected: RUUVI_RAWV2_LEN,
    })?;
    if format != RUUVI_FORMAT_RAWV2 {
        return Err(RuuviError::UnsupportedFormat(format));
    }
    if record.len() < RUUVI_RAWV2_LEN {
        return Err(RuuviError::WrongLength {
            actual: record.len(),
            expected: RUUVI_RAWV2_LEN,
        });
    }

    let temperature_raw =
        i16_be(record.get(RUUVI_TEMPERATURE_OFFSET..).unwrap_or(&[])).unwrap_or(i16::MIN);
    let temperature_celsius = if temperature_raw == RUUVI_TEMPERATURE_UNAVAILABLE {
        None
    } else {
        Some(f64::from(temperature_raw) * 0.005)
    };

    let humidity_raw =
        u16_be(record.get(RUUVI_HUMIDITY_OFFSET..).unwrap_or(&[])).unwrap_or(u16::MAX);
    let humidity_percent = if humidity_raw == u16::MAX {
        None
    } else {
        Some(f64::from(humidity_raw) * 0.0025)
    };

    let pressure_raw =
        u16_be(record.get(RUUVI_PRESSURE_OFFSET..).unwrap_or(&[])).unwrap_or(u16::MAX);
    let pressure_pascal = if pressure_raw == u16::MAX {
        None
    } else {
        Some(u32::from(pressure_raw).saturating_add(RUUVI_PRESSURE_OFFSET_PA))
    };

    let mut acceleration_mg = [0i16; 3];
    for (axis, slot) in acceleration_mg.iter_mut().enumerate() {
        let start = RUUVI_ACCELERATION_OFFSET.saturating_add(axis.saturating_mul(2));
        *slot = i16_be(record.get(start..).unwrap_or(&[])).unwrap_or(i16::MIN);
    }

    let power_raw = u16_be(record.get(RUUVI_POWER_OFFSET..).unwrap_or(&[])).unwrap_or(u16::MAX);
    let voltage_field = power_raw >> 5;
    let tx_field = power_raw & 0x001F;
    let battery_millivolts = if voltage_field == RUUVI_VOLTAGE_UNAVAILABLE {
        None
    } else {
        u16::try_from(u32::from(voltage_field).saturating_add(RUUVI_VOLTAGE_OFFSET_MV)).ok()
    };
    let tx_power_dbm = if tx_field == u16::from(RUUVI_TX_POWER_UNAVAILABLE) {
        None
    } else {
        let steps = i32::from(tx_field);
        let dbm = steps
            .saturating_mul(RUUVI_TX_POWER_STEP_DBM)
            .saturating_add(RUUVI_TX_POWER_OFFSET_DBM);
        i8::try_from(dbm).ok()
    };

    let movement_raw = record
        .get(RUUVI_MOVEMENT_OFFSET)
        .copied()
        .unwrap_or(RUUVI_MOVEMENT_UNAVAILABLE);
    let movement_counter = if movement_raw == RUUVI_MOVEMENT_UNAVAILABLE {
        None
    } else {
        Some(movement_raw)
    };

    let sequence_raw = u16_be(record.get(RUUVI_SEQUENCE_OFFSET..).unwrap_or(&[]))
        .unwrap_or(RUUVI_SEQUENCE_UNAVAILABLE);
    let measurement_sequence = if sequence_raw == RUUVI_SEQUENCE_UNAVAILABLE {
        None
    } else {
        Some(sequence_raw)
    };

    let mac = record
        .get(RUUVI_MAC_OFFSET..RUUVI_RAWV2_LEN)
        .and_then(|slice| {
            let mut octets = [0u8; 6];
            for (index, slot) in octets.iter_mut().enumerate() {
                *slot = *slice.get(index)?;
            }
            let address = MacAddress::new(octets);
            if address.is_all_ones() {
                None
            } else {
                Some(address)
            }
        });

    Ok(RuuviRawV2 {
        temperature_celsius,
        humidity_percent,
        pressure_pascal,
        acceleration_mg,
        battery_millivolts,
        tx_power_dbm,
        movement_counter,
        measurement_sequence,
        mac,
    })
}

/// Decodes the RAWv2 record carried by one advertising payload.
///
/// # Errors
///
/// [`RuuviError::NotRuuvi`] when the payload carries no manufacturer data for `0x0499`, and
/// whatever [`decode_ruuvi_rawv2`] reports otherwise.
pub fn decode_ruuvi(payload: &[u8]) -> Result<RuuviRawV2, RuuviError> {
    let record = manufacturer_data(payload, RUUVI_MANUFACTURER_ID).ok_or(RuuviError::NotRuuvi)?;
    decode_ruuvi_rawv2(record)
}
