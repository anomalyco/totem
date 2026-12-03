//! Pure SwitchBot broadcast decoder.
//!
//! SwitchBot sensors put a device-type byte, a status byte and a battery byte at the front of
//! the service data of the 16-bit service UUID `0xFD3D` (older firmware used `0x000D`), and the
//! meter family additionally repeats its readings in manufacturer specific data under company
//! identifier `0x0969` (older firmware `0x0059`).
//!
//! # Why the manufacturer data is gated
//!
//! The meter-family manufacturer record is only read when the service data of the same
//! advertisement names a meter-family model. Without that gate any device that happens to
//! broadcast a `0x0969` manufacturer record decodes as a thermometer, which is exactly the
//! kind of false positive a passive decoder must not produce.
//!
//! # Temperature scale
//!
//! Bit 7 of the humidity byte says which scale the device is *displaying*. The broadcast
//! temperature itself is documented in degrees Celsius, with a published Celsius-to-Fahrenheit
//! formula for display, so this decoder always reports Celsius and exposes the display flag as
//! [`SwitchBotReading::fahrenheit_display`]. That reading of the vendor table is an
//! interpretation, not a verified behaviour of a physical device.
//!
//! # Encrypted broadcasts
//!
//! Bit 7 of the device-type byte marks an encrypted broadcast. This decoder refuses such a
//! frame outright rather than reading plaintext out of ciphertext.
//!
//! # Sources
//!
//! The service-data layout for the meter family, the contact sensor and the motion sensor, the
//! manufacturer-data layout and the device-type table are from SwitchBot's own open BLE API
//! documentation
//! (<https://github.com/OpenWonderLabs/SwitchBotAPI-BLE/blob/latest/devicetypes/meter.md>,
//! `contactsensor.md` and `motionsensor.md` in the same directory, and the repository
//! `README.md`). Nothing here is copied from another project.

use thiserror::Error;

use crate::adv::{manufacturer_data, service_data_16};

/// 16-bit service UUID current SwitchBot firmware broadcasts its service data under.
pub const SWITCHBOT_SERVICE_UUID: u16 = 0xFD3D;
/// 16-bit service UUID older SwitchBot firmware used.
pub const SWITCHBOT_LEGACY_SERVICE_UUID: u16 = 0x000D;
/// Bluetooth company identifier current SwitchBot firmware broadcasts under.
pub const SWITCHBOT_COMPANY_ID: u16 = 0x0969;
/// Bluetooth company identifier older SwitchBot firmware used.
pub const SWITCHBOT_LEGACY_COMPANY_ID: u16 = 0x0059;

/// Device-type byte for a Meter in normal broadcast mode (`T`).
pub const DEV_TYPE_METER: u8 = 0x54;
/// Device-type byte for a Meter in pairing mode (`t`).
pub const DEV_TYPE_METER_PAIRING: u8 = 0x74;
/// Device-type byte for a Meter Plus (`i`).
pub const DEV_TYPE_METER_PLUS: u8 = 0x69;
/// Device-type byte for an indoor/outdoor thermo-hygrometer (`w`).
pub const DEV_TYPE_OUTDOOR: u8 = 0x77;
/// Device-type byte for a Meter Pro (`4`).
pub const DEV_TYPE_METER_PRO: u8 = 0x34;
/// Device-type byte for a Meter Pro CO2 (`5`).
pub const DEV_TYPE_METER_PRO_CO2: u8 = 0x35;
/// Device-type byte for a Contact Sensor in normal broadcast mode (`d`).
pub const DEV_TYPE_CONTACT: u8 = 0x64;
/// Device-type byte for a Contact Sensor in pairing mode (`D`).
pub const DEV_TYPE_CONTACT_PAIRING: u8 = 0x44;
/// Device-type byte for a Motion Sensor in normal broadcast mode (`s`).
pub const DEV_TYPE_MOTION: u8 = 0x73;
/// Device-type byte for a Motion Sensor in pairing mode (`S`).
pub const DEV_TYPE_MOTION_PAIRING: u8 = 0x53;

/// Mask that keeps the device type and drops the encryption bit of byte 0.
pub const DEVICE_TYPE_MASK: u8 = 0x7F;
/// Bit 7 of byte 0: the broadcast is encrypted.
pub const ENCRYPTION_FLAG: u8 = 0x80;
/// Mask that keeps the battery percentage in byte 2.
pub const BATTERY_MASK: u8 = 0x7F;
/// Bit 6 of byte 1 on a contact or motion sensor: the passive infrared sensor sees movement.
pub const STATUS_MOTION_FLAG: u8 = 0x40;
/// Mask that keeps the temperature tenths in byte 3 of a meter broadcast.
pub const TEMPERATURE_TENTHS_MASK: u8 = 0x0F;
/// Highest temperature-tenths value the format publishes.
pub const MAX_TEMPERATURE_TENTHS: u8 = 9;
/// Bit 7 of byte 4 of a meter broadcast: the temperature is above zero.
pub const TEMPERATURE_SIGN_FLAG: u8 = 0x80;
/// Mask that keeps the temperature integer part in byte 4 of a meter broadcast.
pub const TEMPERATURE_INTEGER_MASK: u8 = 0x7F;
/// Bit 7 of byte 5 of a meter broadcast: the device displays Fahrenheit.
pub const FAHRENHEIT_DISPLAY_FLAG: u8 = 0x80;
/// Mask that keeps the humidity in byte 5 of a meter broadcast.
pub const HUMIDITY_MASK: u8 = 0x7F;
/// Shortest service data every SwitchBot broadcast needs.
pub const MIN_SERVICE_DATA_LEN: usize = 3;
/// Shortest service data a meter-family broadcast needs to carry a temperature and humidity.
pub const MIN_METER_SERVICE_DATA_LEN: usize = 6;
/// Shortest service data a contact-sensor broadcast needs to carry its door state.
pub const MIN_CONTACT_SERVICE_DATA_LEN: usize = 4;
/// Shortest manufacturer record that carries a meter-family temperature and humidity.
pub const MIN_MANUFACTURER_LEN: usize = 11;
/// Shortest manufacturer record that carries a carbon-dioxide reading.
pub const MIN_MANUFACTURER_CO2_LEN: usize = 15;
/// Offset of the temperature-tenths byte inside a meter-family manufacturer record.
pub const MANUFACTURER_TENTHS_OFFSET: usize = 8;
/// Offset of the temperature sign and integer byte inside a meter-family manufacturer record.
pub const MANUFACTURER_TEMPERATURE_OFFSET: usize = 9;
/// Offset of the humidity byte inside a meter-family manufacturer record.
pub const MANUFACTURER_HUMIDITY_OFFSET: usize = 10;
/// Offset of the big-endian carbon-dioxide word inside a meter-family manufacturer record.
pub const MANUFACTURER_CO2_OFFSET: usize = 13;

/// Why a payload is not a SwitchBot broadcast this decoder can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SwitchBotError {
    /// The advertisement carries no SwitchBot service data.
    #[error("the advertisement carries no SwitchBot service data")]
    NotSwitchBot,
    /// The service data is shorter than the three bytes every model shares.
    #[error("SwitchBot service data is shorter than its three common bytes")]
    TooShort,
    /// The device-type byte names a model this decoder does not read.
    #[error("SwitchBot device type {0:#04x} is not a model this decoder reads")]
    UnknownModel(u8),
    /// The broadcast is encrypted, so no field may be read from it.
    #[error("the SwitchBot broadcast is encrypted")]
    Encrypted,
}

/// A SwitchBot model this decoder reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SwitchBotModel {
    /// Meter, in either broadcast mode.
    Meter,
    /// Meter Plus.
    MeterPlus,
    /// Indoor/outdoor thermo-hygrometer.
    Outdoor,
    /// Meter Pro.
    MeterPro,
    /// Meter Pro CO2.
    MeterProCo2,
    /// Contact Sensor, in either broadcast mode.
    Contact,
    /// Motion Sensor, in either broadcast mode.
    Motion,
}

impl SwitchBotModel {
    /// Maps a device-type byte, encryption bit already masked off, onto a model.
    pub const fn from_device_type(device_type: u8) -> Option<Self> {
        match device_type {
            DEV_TYPE_METER | DEV_TYPE_METER_PAIRING => Some(Self::Meter),
            DEV_TYPE_METER_PLUS => Some(Self::MeterPlus),
            DEV_TYPE_OUTDOOR => Some(Self::Outdoor),
            DEV_TYPE_METER_PRO => Some(Self::MeterPro),
            DEV_TYPE_METER_PRO_CO2 => Some(Self::MeterProCo2),
            DEV_TYPE_CONTACT | DEV_TYPE_CONTACT_PAIRING => Some(Self::Contact),
            DEV_TYPE_MOTION | DEV_TYPE_MOTION_PAIRING => Some(Self::Motion),
            _ => None,
        }
    }

    /// Returns `true` for the models that report temperature and humidity.
    pub const fn is_meter_family(self) -> bool {
        matches!(
            self,
            Self::Meter | Self::MeterPlus | Self::Outdoor | Self::MeterPro | Self::MeterProCo2
        )
    }
}

/// The door state a Contact Sensor reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactState {
    /// Hall state 0: the door is closed.
    Closed,
    /// Hall state 1: the door is open.
    Open,
    /// Hall state 2: the door has stayed open past its timeout.
    TimeoutNotClosed,
}

/// One decoded SwitchBot broadcast.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SwitchBotReading {
    /// Model the device-type byte names.
    pub model: SwitchBotModel,
    /// Battery percentage from byte 2, `0..=100` after the reducer clamps it.
    pub battery_percent: u8,
    /// Temperature in degrees Celsius, when the broadcast carries one.
    pub temperature_celsius: Option<f64>,
    /// Relative humidity in percent, when the broadcast carries one.
    pub humidity_percent: Option<f64>,
    /// Whether the device is displaying Fahrenheit.
    pub fahrenheit_display: Option<bool>,
    /// Carbon-dioxide concentration in parts per million, when the broadcast carries one.
    pub co2_ppm: Option<u16>,
    /// Whether the passive infrared sensor sees movement.
    pub motion: Option<bool>,
    /// Door state, on a Contact Sensor.
    pub contact: Option<ContactState>,
}

fn meter_temperature(tenths_byte: u8, value_byte: u8) -> Option<f64> {
    let tenths = tenths_byte & TEMPERATURE_TENTHS_MASK;
    if tenths > MAX_TEMPERATURE_TENTHS {
        return None;
    }
    let integer = value_byte & TEMPERATURE_INTEGER_MASK;
    let magnitude = f64::from(integer) + (f64::from(tenths) / 10.0);
    Some(if value_byte & TEMPERATURE_SIGN_FLAG != 0 {
        magnitude
    } else {
        -magnitude
    })
}

fn meter_humidity(byte: u8) -> f64 {
    f64::from(byte & HUMIDITY_MASK)
}

fn meter_from_service_data(service_data: &[u8]) -> (Option<f64>, Option<f64>, Option<bool>) {
    if service_data.len() < MIN_METER_SERVICE_DATA_LEN {
        return (None, None, None);
    }
    let tenths = match service_data.get(3) {
        Some(byte) => *byte,
        None => return (None, None, None),
    };
    let value = match service_data.get(4) {
        Some(byte) => *byte,
        None => return (None, None, None),
    };
    let humidity = match service_data.get(5) {
        Some(byte) => *byte,
        None => return (None, None, None),
    };
    (
        meter_temperature(tenths, value),
        Some(meter_humidity(humidity)),
        Some(humidity & FAHRENHEIT_DISPLAY_FLAG != 0),
    )
}

fn meter_from_manufacturer(
    record: &[u8],
    model: SwitchBotModel,
) -> (Option<f64>, Option<f64>, Option<bool>, Option<u16>) {
    if record.len() < MIN_MANUFACTURER_LEN {
        return (None, None, None, None);
    }
    let tenths = match record.get(MANUFACTURER_TENTHS_OFFSET) {
        Some(byte) => *byte,
        None => return (None, None, None, None),
    };
    let value = match record.get(MANUFACTURER_TEMPERATURE_OFFSET) {
        Some(byte) => *byte,
        None => return (None, None, None, None),
    };
    let humidity = match record.get(MANUFACTURER_HUMIDITY_OFFSET) {
        Some(byte) => *byte,
        None => return (None, None, None, None),
    };
    let co2 = if model == SwitchBotModel::MeterProCo2 && record.len() >= MIN_MANUFACTURER_CO2_LEN {
        match record.get(MANUFACTURER_CO2_OFFSET..) {
            Some(tail) => {
                let high = tail.first().copied();
                let low = tail.get(1).copied();
                match (high, low) {
                    (Some(high), Some(low)) => Some(u16::from_be_bytes([high, low])),
                    _ => None,
                }
            }
            None => None,
        }
    } else {
        None
    };
    (
        meter_temperature(tenths, value),
        Some(meter_humidity(humidity)),
        Some(humidity & FAHRENHEIT_DISPLAY_FLAG != 0),
        co2,
    )
}

/// Decodes one SwitchBot service-data record, without the two UUID bytes.
///
/// `manufacturer` is the manufacturer record of the same advertisement, without its two
/// company-identifier bytes, when there is one.
///
/// # Errors
///
/// [`SwitchBotError::TooShort`] for a record shorter than the three common bytes,
/// [`SwitchBotError::Encrypted`] when bit 7 of the device-type byte is set, and
/// [`SwitchBotError::UnknownModel`] for a device type this decoder does not read.
pub fn decode_switchbot_service_data(
    service_data: &[u8],
    manufacturer: Option<&[u8]>,
) -> Result<SwitchBotReading, SwitchBotError> {
    if service_data.len() < MIN_SERVICE_DATA_LEN {
        return Err(SwitchBotError::TooShort);
    }
    let first = *service_data.first().ok_or(SwitchBotError::TooShort)?;
    if first & ENCRYPTION_FLAG != 0 {
        return Err(SwitchBotError::Encrypted);
    }
    let model = SwitchBotModel::from_device_type(first & DEVICE_TYPE_MASK)
        .ok_or(SwitchBotError::UnknownModel(first & DEVICE_TYPE_MASK))?;
    let status = *service_data.get(1).ok_or(SwitchBotError::TooShort)?;
    let battery_percent = *service_data.get(2).ok_or(SwitchBotError::TooShort)? & BATTERY_MASK;

    let mut reading = SwitchBotReading {
        model,
        battery_percent,
        temperature_celsius: None,
        humidity_percent: None,
        fahrenheit_display: None,
        co2_ppm: None,
        motion: None,
        contact: None,
    };

    if model.is_meter_family() {
        if let Some(record) = manufacturer {
            let (temperature, humidity, fahrenheit, co2) = meter_from_manufacturer(record, model);
            if temperature.is_some() || humidity.is_some() {
                reading.temperature_celsius = temperature;
                reading.humidity_percent = humidity;
                reading.fahrenheit_display = fahrenheit;
                reading.co2_ppm = co2;
                return Ok(reading);
            }
        }
        let (temperature, humidity, fahrenheit) = meter_from_service_data(service_data);
        reading.temperature_celsius = temperature;
        reading.humidity_percent = humidity;
        reading.fahrenheit_display = fahrenheit;
        return Ok(reading);
    }

    reading.motion = Some(status & STATUS_MOTION_FLAG != 0);

    if model == SwitchBotModel::Contact && service_data.len() >= MIN_CONTACT_SERVICE_DATA_LEN {
        if let Some(sensor) = service_data.get(3) {
            reading.contact = match (*sensor >> 1) & 0x03 {
                0 => Some(ContactState::Closed),
                1 => Some(ContactState::Open),
                2 => Some(ContactState::TimeoutNotClosed),
                _ => None,
            };
        }
    }

    Ok(reading)
}

/// Decodes the SwitchBot broadcast carried by one advertising payload.
///
/// # Errors
///
/// [`SwitchBotError::NotSwitchBot`] when the payload carries no SwitchBot service data, and
/// whatever [`decode_switchbot_service_data`] reports otherwise.
pub fn decode_switchbot(payload: &[u8]) -> Result<SwitchBotReading, SwitchBotError> {
    let service_data = service_data_16(payload, SWITCHBOT_SERVICE_UUID)
        .or_else(|| service_data_16(payload, SWITCHBOT_LEGACY_SERVICE_UUID))
        .ok_or(SwitchBotError::NotSwitchBot)?;
    let manufacturer = manufacturer_data(payload, SWITCHBOT_COMPANY_ID)
        .or_else(|| manufacturer_data(payload, SWITCHBOT_LEGACY_COMPANY_ID));
    decode_switchbot_service_data(service_data, manufacturer)
}
