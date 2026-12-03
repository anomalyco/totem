//! Pure Xiaomi MiBeacon advertisement decoder.
//!
//! MiBeacon frames are carried in the service data of the 16-bit service UUID `0xFE95`. A frame
//! is a little-endian frame-control word, a product identifier, a frame counter, then two
//! optional fields the frame-control word gates — the device address and a capability byte —
//! and finally a list of objects. Each object is a 16-bit identifier, a one-byte length and
//! that many value bytes.
//!
//! # Plaintext only
//!
//! Frame-control bit 3 marks an encrypted frame, whose tail is a three-byte random number and a
//! four-byte message integrity check instead of readable objects. This decoder reports such a
//! frame as [`MibeaconFrame::Encrypted`] and reads nothing from it. Decrypting would need an
//! AES implementation and a per-device binding key; this crate adds no dependency outside the
//! workspace set, and a binding key would be a secret this Adapter does not declare.
//!
//! # Unknown objects are skipped, not fatal
//!
//! Unlike BTHome, a MiBeacon object carries its own length, so an identifier this decoder does
//! not know can be stepped over safely. Unknown objects are therefore skipped and the walk
//! continues; only a length that runs past the end of the frame ends it early, which
//! [`MibeaconFrame::Plaintext`] records as `truncated`.
//!
//! # Sources
//!
//! The header layout and the frame-control bits are from the MiBeacon protocol description
//! (<https://github.com/pvvx/ATC_MiThermometer/blob/master/InfoMijiaBLE/Mijia%20BLE%20MiBeacon%20protocol%20v5.md>).
//! Object identifiers and their value formats are from the Mijia BLE object definition
//! (<https://github.com/pvvx/ATC_MiThermometer/blob/master/InfoMijiaBLE/Mijia%20BLE%20Object%20Definition.md>).
//! Object `0x100D`, which the vendor object table does not list, is taken from the MiBeacon v5
//! header published alongside it
//! (<https://github.com/pvvx/ATC_MiThermometer/blob/master/src/mi_beacon.h>) and is corroborated
//! by an independent reverse-engineering write-up
//! (<https://custom-components.github.io/ble_monitor/MiBeacon_protocol>); treat it as
//! community-verified rather than vendor-published. Nothing here is copied from another
//! project.

use thiserror::Error;

use crate::adv::{service_data_16, MacAddress};

/// 16-bit service UUID MiBeacon frames are carried in.
pub const MIBEACON_SERVICE_UUID: u16 = 0xFE95;
/// Length of the fixed header: frame control, product identifier and frame counter.
pub const MIBEACON_HEADER_LEN: usize = 5;
/// Length of the optional address field.
pub const MIBEACON_MAC_LEN: usize = 6;
/// Length of the optional capability field.
pub const MIBEACON_CAPABILITY_LEN: usize = 1;
/// Bytes of overhead in front of one object's value: identifier and length.
pub const MIBEACON_OBJECT_OVERHEAD: usize = 3;
/// Largest object value this decoder reads; a longer declared length ends the walk.
pub const MAX_MIBEACON_OBJECT_LEN: usize = 16;
/// Largest number of objects one frame may contribute.
pub const MAX_MIBEACON_OBJECTS: usize = 32;

/// Frame-control bit 3: the frame is encrypted.
pub const FC_ENCRYPTED: u16 = 0x0008;
/// Frame-control bit 4: the frame carries the device address.
pub const FC_MAC_INCLUDE: u16 = 0x0010;
/// Frame-control bit 5: the frame carries a capability byte.
pub const FC_CAPABILITY_INCLUDE: u16 = 0x0020;
/// Frame-control bit 6: the frame carries objects.
pub const FC_OBJECT_INCLUDE: u16 = 0x0040;
/// Frame-control bit 7: the frame carries mesh data.
pub const FC_MESH: u16 = 0x0080;
/// Frame-control bit 8: the device is bound.
pub const FC_REGISTERED: u16 = 0x0100;
/// Frame-control bit 9: the device asks to be bound.
pub const FC_SOLICITED: u16 = 0x0200;
/// Position of the two-bit authentication-mode field.
pub const FC_AUTH_MODE_SHIFT: u16 = 10;
/// Width of the two-bit authentication-mode field.
pub const FC_AUTH_MODE_MASK: u16 = 0x0003;
/// Position of the four-bit protocol-version field.
pub const FC_VERSION_SHIFT: u16 = 12;
/// Width of the four-bit protocol-version field.
pub const FC_VERSION_MASK: u16 = 0x000F;

/// Object identifier: temperature, signed, 0.1 degrees Celsius.
pub const OBJECT_TEMPERATURE: u16 = 0x1004;
/// Object identifier: relative humidity, unsigned, 0.1 percent.
pub const OBJECT_HUMIDITY: u16 = 0x1006;
/// Object identifier: illuminance, unsigned 24-bit, lux.
pub const OBJECT_ILLUMINANCE: u16 = 0x1007;
/// Object identifier: soil moisture, unsigned, percent.
pub const OBJECT_MOISTURE: u16 = 0x1008;
/// Object identifier: battery percentage.
pub const OBJECT_BATTERY: u16 = 0x100A;
/// Object identifier: temperature and humidity in one value.
pub const OBJECT_TEMPERATURE_HUMIDITY: u16 = 0x100D;
/// Object identifier: how long nobody has moved, in seconds.
pub const OBJECT_IDLE_SECONDS: u16 = 0x1017;
/// Object identifier: door sensor state.
pub const OBJECT_DOOR: u16 = 0x1019;
/// Event identifier: someone is moving, with an illuminance reading.
pub const EVENT_MOTION_WITH_LIGHT: u16 = 0x000F;

/// Why a payload is not a MiBeacon frame this decoder can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MibeaconError {
    /// The advertisement carries no service data for `0xFE95`.
    #[error("the advertisement carries no MiBeacon service data")]
    NotMibeacon,
    /// The service data is shorter than the fixed header.
    #[error("MiBeacon service data is shorter than its fixed header")]
    TooShort,
    /// The frame-control word gates a field the frame does not actually carry.
    #[error("MiBeacon frame control announces a field the frame does not carry")]
    TruncatedHeader,
}

/// The header of a MiBeacon frame, decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MibeaconHeader {
    /// Raw frame-control word.
    pub frame_control: u16,
    /// Product identifier.
    pub product_id: u16,
    /// Frame counter, used to drop retransmissions.
    pub frame_counter: u8,
    /// Protocol version from bits 12 to 15.
    pub version: u8,
    /// Authentication mode from bits 10 and 11.
    pub auth_mode: u8,
    /// Whether the frame is encrypted.
    pub encrypted: bool,
    /// Whether the frame carries the device address.
    pub mac_included: bool,
    /// Whether the frame carries a capability byte.
    pub capability_included: bool,
    /// Whether the frame carries objects.
    pub object_included: bool,
    /// Whether the frame carries mesh data.
    pub mesh: bool,
    /// Whether the device is bound.
    pub registered: bool,
    /// Whether the device asks to be bound.
    pub solicited: bool,
    /// Address the frame carries, when it carries one.
    pub mac: Option<MacAddress>,
    /// Capability byte the frame carries, when it carries one.
    pub capability: Option<u8>,
}

impl MibeaconHeader {
    /// Decodes one frame-control word.
    pub const fn from_frame_control(frame_control: u16) -> Self {
        Self {
            frame_control,
            product_id: 0,
            frame_counter: 0,
            version: ((frame_control >> FC_VERSION_SHIFT) & FC_VERSION_MASK) as u8,
            auth_mode: ((frame_control >> FC_AUTH_MODE_SHIFT) & FC_AUTH_MODE_MASK) as u8,
            encrypted: frame_control & FC_ENCRYPTED != 0,
            mac_included: frame_control & FC_MAC_INCLUDE != 0,
            capability_included: frame_control & FC_CAPABILITY_INCLUDE != 0,
            object_included: frame_control & FC_OBJECT_INCLUDE != 0,
            mesh: frame_control & FC_MESH != 0,
            registered: frame_control & FC_REGISTERED != 0,
            solicited: frame_control & FC_SOLICITED != 0,
            mac: None,
            capability: None,
        }
    }
}

/// The state a door-sensor object reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MibeaconDoorState {
    /// Value `0x00`.
    Open,
    /// Value `0x01`.
    Closed,
    /// Value `0x02`: the door stayed open past its timeout.
    TimeoutNotClosed,
    /// Value `0x03`.
    Reset,
    /// A value this decoder does not know.
    Unknown(u8),
}

impl MibeaconDoorState {
    /// Maps one door-state byte.
    pub const fn from_value(value: u8) -> Self {
        match value {
            0x00 => Self::Open,
            0x01 => Self::Closed,
            0x02 => Self::TimeoutNotClosed,
            0x03 => Self::Reset,
            other => Self::Unknown(other),
        }
    }

    /// Returns `true` when the door is open in any sense, including the timeout state.
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Open | Self::TimeoutNotClosed)
    }
}

/// One decoded MiBeacon object.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MibeaconObject {
    /// Object `0x1004`: temperature in degrees Celsius.
    TemperatureCelsius(f64),
    /// Object `0x1006`: relative humidity in percent.
    HumidityPercent(f64),
    /// Object `0x1007`: illuminance in lux.
    IlluminanceLux(u32),
    /// Object `0x1008`: soil moisture in percent.
    MoisturePercent(u8),
    /// Object `0x100A`: battery percentage.
    BatteryPercent(u8),
    /// Object `0x100D`: temperature and humidity in one value.
    TemperatureHumidity {
        /// Temperature in degrees Celsius.
        celsius: f64,
        /// Relative humidity in percent.
        percent: f64,
    },
    /// Object `0x1017`: how long nobody has moved. Zero seconds means somebody is moving now.
    Idle {
        /// Whether the frame reports movement.
        detected: bool,
        /// Seconds since movement was last seen.
        idle_seconds: u32,
    },
    /// Object `0x1019`: door sensor state.
    Door(MibeaconDoorState),
    /// Event `0x000F`: somebody is moving, with an illuminance reading.
    MotionWithLight {
        /// Always `true`: the event itself reports movement.
        detected: bool,
        /// Illuminance in lux.
        lux: u32,
    },
}

fn u16_le(data: &[u8]) -> Option<u16> {
    let slice = data.get(..2)?;
    let low = *slice.first()?;
    let high = *slice.get(1)?;
    Some(u16::from_le_bytes([low, high]))
}

fn i16_le(data: &[u8]) -> Option<i16> {
    let slice = data.get(..2)?;
    let low = *slice.first()?;
    let high = *slice.get(1)?;
    Some(i16::from_le_bytes([low, high]))
}

fn u24_le(data: &[u8]) -> Option<u32> {
    let slice = data.get(..3)?;
    let low = u32::from(*slice.first()?);
    let mid = u32::from(*slice.get(1)?);
    let high = u32::from(*slice.get(2)?);
    Some(low | (mid << 8) | (high << 16))
}

fn u32_le(data: &[u8]) -> Option<u32> {
    let slice = data.get(..4)?;
    let a = *slice.first()?;
    let b = *slice.get(1)?;
    let c = *slice.get(2)?;
    let d = *slice.get(3)?;
    Some(u32::from_le_bytes([a, b, c, d]))
}

fn bytes6(data: &[u8]) -> Option<[u8; 6]> {
    let slice = data.get(..6)?;
    let mut octets = [0u8; 6];
    for (index, slot) in octets.iter_mut().enumerate() {
        *slot = *slice.get(index)?;
    }
    Some(octets)
}

/// Decodes one object identifier and its value bytes.
///
/// Returns `None` for an identifier this decoder does not read and for a value whose length is
/// not the one that identifier publishes; the caller steps over the object and continues.
pub fn decode_mibeacon_object(id: u16, data: &[u8]) -> Option<MibeaconObject> {
    match id {
        OBJECT_TEMPERATURE if data.len() == 2 => Some(MibeaconObject::TemperatureCelsius(
            f64::from(i16_le(data)?) * 0.1,
        )),
        OBJECT_HUMIDITY if data.len() == 2 => Some(MibeaconObject::HumidityPercent(
            f64::from(u16_le(data)?) * 0.1,
        )),
        OBJECT_ILLUMINANCE if data.len() == 3 => {
            Some(MibeaconObject::IlluminanceLux(u24_le(data)?))
        }
        OBJECT_MOISTURE if data.len() == 1 => {
            Some(MibeaconObject::MoisturePercent(data.first().copied()?))
        }
        OBJECT_BATTERY if !data.is_empty() => {
            Some(MibeaconObject::BatteryPercent(data.first().copied()?))
        }
        OBJECT_TEMPERATURE_HUMIDITY if data.len() == 4 => {
            let celsius = f64::from(i16_le(data)?) * 0.1;
            let percent = f64::from(u16_le(data.get(2..)?)?) * 0.1;
            Some(MibeaconObject::TemperatureHumidity { celsius, percent })
        }
        OBJECT_IDLE_SECONDS if data.len() == 4 => {
            let idle_seconds = u32_le(data)?;
            Some(MibeaconObject::Idle {
                detected: idle_seconds == 0,
                idle_seconds,
            })
        }
        OBJECT_DOOR if data.len() == 1 => Some(MibeaconObject::Door(
            MibeaconDoorState::from_value(data.first().copied()?),
        )),
        EVENT_MOTION_WITH_LIGHT if data.len() == 3 => Some(MibeaconObject::MotionWithLight {
            detected: true,
            lux: u24_le(data)?,
        }),
        _ => None,
    }
}

/// One decoded MiBeacon frame.
#[derive(Debug, Clone, PartialEq)]
pub enum MibeaconFrame {
    /// A plaintext frame: its header and every object the walk reached.
    Plaintext {
        /// Header, decoded.
        header: MibeaconHeader,
        /// Objects in wire order, unknown identifiers omitted.
        objects: Vec<MibeaconObject>,
        /// Whether the walk ended early because a declared length ran past the frame.
        truncated: bool,
    },
    /// An encrypted frame: its header and nothing else.
    Encrypted {
        /// Header, decoded.
        header: MibeaconHeader,
    },
}

impl MibeaconFrame {
    /// Returns the decoded header of either frame kind.
    pub const fn header(&self) -> MibeaconHeader {
        match self {
            Self::Plaintext { header, .. } | Self::Encrypted { header } => *header,
        }
    }
}

/// Decodes the service data of a MiBeacon frame, without the two UUID bytes.
///
/// # Errors
///
/// [`MibeaconError::TooShort`] for service data shorter than the fixed header, and
/// [`MibeaconError::TruncatedHeader`] when the frame-control word announces an address or a
/// capability byte the frame does not carry.
pub fn decode_mibeacon_service_data(service_data: &[u8]) -> Result<MibeaconFrame, MibeaconError> {
    let frame_control =
        u16_le(service_data.get(..2).unwrap_or(&[])).ok_or(MibeaconError::TooShort)?;
    let product_id =
        u16_le(service_data.get(2..4).unwrap_or(&[])).ok_or(MibeaconError::TooShort)?;
    let frame_counter = service_data
        .get(4)
        .copied()
        .ok_or(MibeaconError::TooShort)?;

    let mut header = MibeaconHeader::from_frame_control(frame_control);
    header.product_id = product_id;
    header.frame_counter = frame_counter;

    let mut offset = MIBEACON_HEADER_LEN;
    if header.mac_included {
        let octets = bytes6(service_data.get(offset..).unwrap_or(&[]))
            .ok_or(MibeaconError::TruncatedHeader)?;
        header.mac = Some(MacAddress::new(octets));
        offset = offset.saturating_add(MIBEACON_MAC_LEN);
    }
    if header.capability_included {
        let capability = service_data
            .get(offset)
            .copied()
            .ok_or(MibeaconError::TruncatedHeader)?;
        header.capability = Some(capability);
        offset = offset.saturating_add(MIBEACON_CAPABILITY_LEN);
    }

    if header.encrypted {
        return Ok(MibeaconFrame::Encrypted { header });
    }

    let mut objects: Vec<MibeaconObject> = Vec::new();
    let mut truncated = false;
    let mut cursor = offset;
    if header.object_included {
        loop {
            if objects.len() >= MAX_MIBEACON_OBJECTS {
                truncated = service_data
                    .get(cursor..)
                    .map(|rest| !rest.is_empty())
                    .unwrap_or(false);
                break;
            }
            let Some(rest) = service_data.get(cursor..) else {
                truncated = true;
                break;
            };
            if rest.is_empty() {
                break;
            }
            let Some(id) = u16_le(rest.get(..2).unwrap_or(&[])) else {
                truncated = true;
                break;
            };
            let Some(length_byte) = rest.get(2).copied() else {
                truncated = true;
                break;
            };
            let length = usize::from(length_byte);
            if length > MAX_MIBEACON_OBJECT_LEN {
                truncated = true;
                break;
            }
            let Some(value) = rest
                .get(MIBEACON_OBJECT_OVERHEAD..)
                .and_then(|tail| tail.get(..length))
            else {
                truncated = true;
                break;
            };
            if let Some(object) = decode_mibeacon_object(id, value) {
                objects.push(object);
            }
            let Some(next) = cursor
                .checked_add(MIBEACON_OBJECT_OVERHEAD)
                .and_then(|value| value.checked_add(length))
            else {
                truncated = true;
                break;
            };
            cursor = next;
        }
    }

    Ok(MibeaconFrame::Plaintext {
        header,
        objects,
        truncated,
    })
}

/// Decodes the MiBeacon frame carried by one advertising payload.
///
/// # Errors
///
/// [`MibeaconError::NotMibeacon`] when the payload carries no service data for `0xFE95`, and
/// whatever [`decode_mibeacon_service_data`] reports otherwise.
pub fn decode_mibeacon(payload: &[u8]) -> Result<MibeaconFrame, MibeaconError> {
    let service_data =
        service_data_16(payload, MIBEACON_SERVICE_UUID).ok_or(MibeaconError::NotMibeacon)?;
    decode_mibeacon_service_data(service_data)
}
