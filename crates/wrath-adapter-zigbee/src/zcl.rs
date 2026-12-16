//! Pure Zigbee Cluster Library (ZCL) frame decoder for native coordinator frames.
//!
//! Everything here is a function from bytes to values: no socket, no clock, no task, no
//! lock. A recorded frame replays to exactly the same reports, which is what lets a native
//! coordinator capture be replayed in a test.
//!
//! # What is decoded
//!
//! A frame is the ZCL payload starting at the *frame control* byte (the APS/AF headers that
//! carry the cluster id are the host transport's business, which is why every entry point
//! takes the cluster id as an explicit argument):
//!
//! ```text
//! frame control (1) | [manufacturer code (2)] | sequence (1) | command id (1) | body
//! ```
//!
//! Two body shapes are modelled:
//!
//! - **Profile-wide attribute records** — `Report Attributes` (`0x0A`) and
//!   `Read Attributes Response` (`0x01`), whose records are
//!   `attribute id (u16 LE) | [status (u8)] | data type (u8) | value`.
//! - **Cluster-specific `IAS Zone` `Zone Status Change Notification`** (`0x00` on cluster
//!   `0x0500`), whose body is `zone status (u16 LE) | extended status (u8) | zone id (u8) |
//!   delay (u16 LE)`.
//!
//! Anything else is reported as [`ZclError::UnsupportedCommand`] rather than guessed at.
//!
//! # What is deliberately not modelled
//!
//! - The `IAS Zone Type` attribute is not decoded, so a zone notification cannot say *which*
//!   kind of alarm it is. [`ias_zone_fields`] therefore takes the kind the device's exposes
//!   already declared (see `crate::codec`).
//! - The `Metering` (`0x0702`) and `Electrical Measurement` (`0x0B04`) clusters carry a
//!   multiplier/divisor attribute that this decoder does not read, so no power or energy
//!   field is derived from them: a wrong scale is worse than no reading.
//! - Only the fixed data-type set below is decoded; any other type is an error rather than a
//!   skipped record, so a truncated or unexpected frame can never be silently half-read.
//!
//! Cluster and attribute identifiers are the public ZCL identifiers
//! (<https://zigbeealliance.org/wp-content/uploads/2021/10/07-5123-06-zigbee-cluster-library-specification.pdf>);
//! attribute *semantics* (scaling, enumerations) that could not be verified against the
//! specification are documented as inferred at the point of use and fall back to "no field".

use std::fmt;

use serde_json::{json, Value};

/// Largest frame this decoder accepts, in bytes.
///
/// A report frame is a handful of attribute records; anything larger is a transport fault or
/// a frame this decoder does not model, and is rejected rather than parsed.
pub const MAX_FRAME_BYTES: usize = 2048;

/// Largest number of attribute records read from one frame.
pub const MAX_REPORTS: usize = 32;

/// Frame-control bit marking a manufacturer-specific frame (two extra header bytes).
const FRAME_CONTROL_MANUFACTURER_SPECIFIC: u8 = 0b0000_0100;
/// Frame-control bits selecting the frame type.
const FRAME_TYPE_MASK: u8 = 0b0000_0011;
/// Profile-wide frame type (attribute commands).
const FRAME_TYPE_PROFILE_WIDE: u8 = 0b0000_0000;
/// Cluster-specific frame type (cluster commands).
const FRAME_TYPE_CLUSTER_SPECIFIC: u8 = 0b0000_0001;

/// `Read Attributes Response` command id.
const COMMAND_READ_ATTRIBUTES_RESPONSE: u8 = 0x01;
/// `Report Attributes` command id.
const COMMAND_REPORT_ATTRIBUTES: u8 = 0x0A;
/// `Zone Status Change Notification` command id on the IAS Zone cluster.
const COMMAND_IAS_ZONE_STATUS_CHANGE: u8 = 0x00;

/// ZCL `boolean` data type.
pub const DATA_TYPE_BOOLEAN: u8 = 0x10;
/// ZCL `unsigned 8-bit` data type.
pub const DATA_TYPE_UINT8: u8 = 0x20;
/// ZCL `unsigned 16-bit` data type.
pub const DATA_TYPE_UINT16: u8 = 0x21;
/// ZCL `unsigned 32-bit` data type.
pub const DATA_TYPE_UINT32: u8 = 0x23;
/// ZCL `signed 8-bit` data type.
pub const DATA_TYPE_INT8: u8 = 0x28;
/// ZCL `signed 16-bit` data type.
pub const DATA_TYPE_INT16: u8 = 0x29;
/// ZCL `signed 32-bit` data type.
pub const DATA_TYPE_INT32: u8 = 0x2B;
/// ZCL `single precision` data type.
pub const DATA_TYPE_SINGLE: u8 = 0x39;

/// `Power Configuration` cluster.
pub const CLUSTER_POWER_CONFIGURATION: u16 = 0x0001;
/// `On/Off` cluster.
pub const CLUSTER_ON_OFF: u16 = 0x0006;
/// `Level Control` cluster.
pub const CLUSTER_LEVEL_CONTROL: u16 = 0x0008;
/// `Door Lock` cluster.
pub const CLUSTER_DOOR_LOCK: u16 = 0x0101;
/// `Window Covering` cluster.
pub const CLUSTER_WINDOW_COVERING: u16 = 0x0102;
/// `Thermostat` cluster.
pub const CLUSTER_THERMOSTAT: u16 = 0x0201;
/// `Color Control` cluster.
pub const CLUSTER_COLOR_CONTROL: u16 = 0x0300;
/// `Illuminance Measurement` cluster.
pub const CLUSTER_ILLUMINANCE: u16 = 0x0400;
/// `Temperature Measurement` cluster.
pub const CLUSTER_TEMPERATURE: u16 = 0x0402;
/// `Relative Humidity Measurement` cluster.
pub const CLUSTER_HUMIDITY: u16 = 0x0405;
/// `IAS Zone` cluster.
pub const CLUSTER_IAS_ZONE: u16 = 0x0500;

/// Every reason a frame is rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZclError {
    /// The frame is longer than [`MAX_FRAME_BYTES`].
    FrameTooLong {
        /// The limit that was exceeded.
        limit: usize,
        /// The length that was seen.
        actual: usize,
    },
    /// The frame ends before its header does.
    HeaderTooShort {
        /// The number of bytes available.
        actual: usize,
    },
    /// The frame carries more attribute records than [`MAX_REPORTS`].
    TooManyReports {
        /// The limit that was exceeded.
        limit: usize,
    },
    /// A record carries a data type this decoder does not model.
    UnknownDataType {
        /// The ZCL data type identifier.
        data_type: u8,
    },
    /// A record's value runs past the end of the frame.
    TruncatedValue {
        /// The ZCL data type identifier.
        data_type: u8,
        /// Bytes the value needs.
        needed: usize,
        /// Bytes that were available.
        available: usize,
    },
    /// Bytes remain that cannot start another record.
    TrailingBytes {
        /// How many bytes were left over.
        count: usize,
    },
    /// The frame is well formed but carries a command this decoder does not model.
    UnsupportedCommand {
        /// Cluster the frame was attributed to.
        cluster: u16,
        /// Command identifier in the header.
        command: u8,
        /// Frame type in the header.
        frame_type: u8,
    },
}

impl fmt::Display for ZclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLong { limit, actual } => {
                write!(
                    f,
                    "zcl frame of {actual} bytes exceeds the {limit} byte limit"
                )
            }
            Self::HeaderTooShort { actual } => {
                write!(f, "zcl frame of {actual} bytes ends inside its header")
            }
            Self::TooManyReports { limit } => {
                write!(f, "zcl frame carries more than {limit} attribute records")
            }
            Self::UnknownDataType { data_type } => {
                write!(f, "zcl data type 0x{data_type:02x} is not modelled")
            }
            Self::TruncatedValue {
                data_type,
                needed,
                available,
            } => write!(
                f,
                "zcl value of type 0x{data_type:02x} needs {needed} bytes, {available} available"
            ),
            Self::TrailingBytes { count } => {
                write!(f, "{count} trailing bytes cannot start an attribute record")
            }
            Self::UnsupportedCommand {
                cluster,
                command,
                frame_type,
            } => write!(
                f,
                "zcl command 0x{command:02x} (frame type {frame_type}) on cluster \
                 0x{cluster:04x} is not modelled"
            ),
        }
    }
}

impl std::error::Error for ZclError {}

/// One decoded ZCL value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ZclValue {
    /// `boolean`.
    Boolean(bool),
    /// `unsigned 8-bit`.
    Uint8(u8),
    /// `unsigned 16-bit`.
    Uint16(u16),
    /// `unsigned 32-bit`.
    Uint32(u32),
    /// `signed 8-bit`.
    Int8(i8),
    /// `signed 16-bit`.
    Int16(i16),
    /// `signed 32-bit`.
    Int32(i32),
    /// `single precision` float.
    Single(f32),
}

impl ZclValue {
    /// The value as a finite `f64`, or `None` for a boolean or a non-finite float.
    #[must_use]
    pub fn as_f64(self) -> Option<f64> {
        match self {
            Self::Boolean(_) => None,
            Self::Uint8(value) => Some(f64::from(value)),
            Self::Uint16(value) => Some(f64::from(value)),
            Self::Uint32(value) => Some(f64::from(value)),
            Self::Int8(value) => Some(f64::from(value)),
            Self::Int16(value) => Some(f64::from(value)),
            Self::Int32(value) => Some(f64::from(value)),
            Self::Single(value) if value.is_finite() => Some(f64::from(value)),
            Self::Single(_) => None,
        }
    }

    /// The value as a `bool`, for the `boolean` data type only.
    #[must_use]
    pub fn as_bool(self) -> Option<bool> {
        match self {
            Self::Boolean(value) => Some(value),
            _ => None,
        }
    }

    /// The value as a `u64` when it is an unsigned integer.
    #[must_use]
    pub fn as_u64(self) -> Option<u64> {
        match self {
            Self::Uint8(value) => Some(u64::from(value)),
            Self::Uint16(value) => Some(u64::from(value)),
            Self::Uint32(value) => Some(u64::from(value)),
            _ => None,
        }
    }
}

/// One attribute record read from a report or read-response frame.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ZclAttributeReport {
    /// Cluster the frame was attributed to.
    pub cluster: u16,
    /// Attribute identifier.
    pub attribute: u16,
    /// ZCL data type identifier the value was read as.
    pub data_type: u8,
    /// The decoded value.
    pub value: ZclValue,
}

/// Decoded `IAS Zone` zone status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IasZoneStatus {
    /// The raw `zone status` bit field.
    pub status: u16,
    /// Bit 0: the primary alarm is active.
    pub alarm1: bool,
    /// Bit 1: the secondary alarm is active.
    pub alarm2: bool,
    /// Bit 2: the zone reports tampering.
    pub tamper: bool,
    /// Bit 3: the zone's battery is low.
    pub battery_low: bool,
}

/// One decoded report.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ZclReport {
    /// An attribute record.
    Attribute(ZclAttributeReport),
    /// An `IAS Zone` status notification.
    IasZone(IasZoneStatus),
}

/// The alarm a zone notification is mapped onto.
///
/// The `IAS Zone Type` attribute is not decoded, so the kind comes from what the device
/// already declared rather than from the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IasZoneKind {
    /// A door/window contact.
    Contact,
    /// A motion sensor.
    Motion,
    /// A water-leak sensor.
    Leak,
    /// A smoke sensor.
    Smoke,
    /// A carbon-monoxide sensor.
    Co,
}

impl IasZoneKind {
    /// Every kind, in the fixed priority order used when a device declares several.
    pub const ALL: [IasZoneKind; 5] = [
        IasZoneKind::Contact,
        IasZoneKind::Motion,
        IasZoneKind::Leak,
        IasZoneKind::Smoke,
        IasZoneKind::Co,
    ];
}

/// Header fields plus the offset the body starts at.
struct Header {
    frame_type: u8,
    command: u8,
    body: usize,
}

/// Splits the ZCL header, honouring the manufacturer-specific bit.
fn split_header(frame: &[u8]) -> Result<Header, ZclError> {
    if frame.len() > MAX_FRAME_BYTES {
        return Err(ZclError::FrameTooLong {
            limit: MAX_FRAME_BYTES,
            actual: frame.len(),
        });
    }
    let Some(&control) = frame.first() else {
        return Err(ZclError::HeaderTooShort { actual: 0 });
    };
    let manufacturer_specific = control & FRAME_CONTROL_MANUFACTURER_SPECIFIC != 0;
    // frame control | [manufacturer code (2)] | sequence | command
    let header_bytes = if manufacturer_specific { 5 } else { 3 };
    if frame.len() < header_bytes {
        return Err(ZclError::HeaderTooShort {
            actual: frame.len(),
        });
    }
    Ok(Header {
        frame_type: control & FRAME_TYPE_MASK,
        command: frame[header_bytes - 1],
        body: header_bytes,
    })
}

/// Reads one value of `data_type`, returning it with the bytes it consumed.
fn read_value(data_type: u8, bytes: &[u8]) -> Result<(ZclValue, usize), ZclError> {
    let needed = match data_type {
        DATA_TYPE_BOOLEAN | DATA_TYPE_UINT8 | DATA_TYPE_INT8 => 1,
        DATA_TYPE_UINT16 | DATA_TYPE_INT16 => 2,
        DATA_TYPE_UINT32 | DATA_TYPE_INT32 | DATA_TYPE_SINGLE => 4,
        other => return Err(ZclError::UnknownDataType { data_type: other }),
    };
    if bytes.len() < needed {
        return Err(ZclError::TruncatedValue {
            data_type,
            needed,
            available: bytes.len(),
        });
    }
    let value = match data_type {
        DATA_TYPE_BOOLEAN => ZclValue::Boolean(bytes[0] != 0),
        DATA_TYPE_UINT8 => ZclValue::Uint8(bytes[0]),
        DATA_TYPE_UINT16 => ZclValue::Uint16(u16::from_le_bytes([bytes[0], bytes[1]])),
        DATA_TYPE_UINT32 => {
            ZclValue::Uint32(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        DATA_TYPE_INT8 => ZclValue::Int8(bytes[0] as i8),
        DATA_TYPE_INT16 => ZclValue::Int16(i16::from_le_bytes([bytes[0], bytes[1]])),
        DATA_TYPE_INT32 => {
            ZclValue::Int32(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        _ => ZclValue::Single(f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
    };
    Ok((value, needed))
}

/// Reads every attribute record in `body`.
///
/// `with_status` selects the `Read Attributes Response` shape, whose records carry a status
/// byte; a record that reports a failure carries no value and is skipped.
fn read_attribute_records(
    cluster: u16,
    body: &[u8],
    with_status: bool,
) -> Result<Vec<ZclAttributeReport>, ZclError> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < body.len() {
        if out.len() >= MAX_REPORTS {
            return Err(ZclError::TooManyReports { limit: MAX_REPORTS });
        }
        let remaining = body.len() - cursor;
        // attribute id (2) + status (1) or data type (1)
        if remaining < 3 {
            return Err(ZclError::TrailingBytes { count: remaining });
        }
        let attribute = u16::from_le_bytes([body[cursor], body[cursor + 1]]);
        cursor += 2;
        if with_status {
            let status = body[cursor];
            cursor += 1;
            if status != 0 {
                continue;
            }
        }
        let data_type = body[cursor];
        cursor += 1;
        let (value, used) = read_value(data_type, &body[cursor..])?;
        cursor += used;
        out.push(ZclAttributeReport {
            cluster,
            attribute,
            data_type,
            value,
        });
    }
    Ok(out)
}

/// Decodes an `IAS Zone` `Zone Status Change Notification` body.
///
/// Bytes after the six-byte body are ignored: the notification's tail is optional.
fn decode_ias_zone_status_body(body: &[u8]) -> Result<IasZoneStatus, ZclError> {
    if body.len() < 6 {
        return Err(ZclError::TruncatedValue {
            data_type: DATA_TYPE_UINT16,
            needed: 6,
            available: body.len(),
        });
    }
    let status = u16::from_le_bytes([body[0], body[1]]);
    Ok(IasZoneStatus {
        status,
        alarm1: status & 0x0001 != 0,
        alarm2: status & 0x0002 != 0,
        tamper: status & 0x0004 != 0,
        battery_low: status & 0x0008 != 0,
    })
}

/// Decodes one ZCL frame attributed to `cluster`.
///
/// # Errors
///
/// [`ZclError`] for a frame that is too long, ends inside its header or a value, carries a
/// data type this decoder does not model, or carries a command it does not model.
pub fn decode_cluster_frame(cluster: u16, frame: &[u8]) -> Result<Vec<ZclReport>, ZclError> {
    let header = split_header(frame)?;
    let body = &frame[header.body..];
    match header.frame_type {
        FRAME_TYPE_CLUSTER_SPECIFIC => {
            if cluster == CLUSTER_IAS_ZONE && header.command == COMMAND_IAS_ZONE_STATUS_CHANGE {
                Ok(vec![ZclReport::IasZone(decode_ias_zone_status_body(body)?)])
            } else {
                Err(ZclError::UnsupportedCommand {
                    cluster,
                    command: header.command,
                    frame_type: header.frame_type,
                })
            }
        }
        FRAME_TYPE_PROFILE_WIDE => match header.command {
            COMMAND_REPORT_ATTRIBUTES => Ok(read_attribute_records(cluster, body, false)?
                .into_iter()
                .map(ZclReport::Attribute)
                .collect()),
            COMMAND_READ_ATTRIBUTES_RESPONSE => Ok(read_attribute_records(cluster, body, true)?
                .into_iter()
                .map(ZclReport::Attribute)
                .collect()),
            other => Err(ZclError::UnsupportedCommand {
                cluster,
                command: other,
                frame_type: header.frame_type,
            }),
        },
        other => Err(ZclError::UnsupportedCommand {
            cluster,
            command: header.command,
            frame_type: other,
        }),
    }
}

/// Maps one attribute report onto the device-state field it implies.
///
/// Returns `None` for an attribute this decoder does not model, and for a value whose
/// enumeration it cannot verify — a lock state it does not recognise, for example, produces
/// no field rather than a wrong one.
///
/// Scaling follows the ZCL attribute definitions: temperature and humidity measurements are
/// hundredths, colour coordinates are `u16` fractions of 1.0, and
/// `BatteryPercentageRemaining` is reported in half-percent steps.
#[must_use]
pub fn attribute_field(
    cluster: u16,
    attribute: u16,
    value: ZclValue,
) -> Option<(&'static str, Value)> {
    match (cluster, attribute) {
        (CLUSTER_ON_OFF, 0x0000) => {
            let on = value
                .as_bool()
                .or_else(|| value.as_u64().map(|raw| raw != 0))?;
            Some(("state", json!(if on { "ON" } else { "OFF" })))
        }
        (CLUSTER_LEVEL_CONTROL, 0x0000) => Some(("brightness", json!(value.as_u64()?))),
        (CLUSTER_COLOR_CONTROL, 0x0000 | 0x0001) => {
            let raw = u8::try_from(value.as_u64()?).ok()?;
            if raw == 255 {
                return None;
            }
            let fraction = f64::from(raw) / 254.0;
            Some(if attribute == 0 {
                ("hue", json!(fraction * 360.0))
            } else {
                ("saturation", json!(fraction))
            })
        }
        (CLUSTER_COLOR_CONTROL, 0x0003 | 0x0004) => {
            let raw = u16::try_from(value.as_u64()?).ok()?;
            Some((
                if attribute == 3 { "color_x" } else { "color_y" },
                json!(f64::from(raw) / 65536.0),
            ))
        }
        (CLUSTER_COLOR_CONTROL, 0x0007) => Some(("color_temp", json!(value.as_u64()?))),
        (CLUSTER_THERMOSTAT, 0x0000) => {
            let raw = value.as_f64()?;
            Some(("local_temperature", json!(raw / 100.0)))
        }
        (CLUSTER_THERMOSTAT, 0x0012) => {
            let raw = value.as_f64()?;
            Some(("current_heating_setpoint", json!(raw / 100.0)))
        }
        (CLUSTER_THERMOSTAT, 0x001C) => {
            let mode = thermostat_mode_word(value.as_u64()?)?;
            Some(("system_mode", json!(mode)))
        }
        (CLUSTER_DOOR_LOCK, 0x0000) => {
            let word = lock_state_word(value.as_u64()?)?;
            Some(("lock_state", json!(word)))
        }
        // `CurrentPositionLiftPercentage` and `CurrentPositionTiltPercentage` count how far
        // the covering is *closed* (0 fully open, 100 fully closed). The bridge's state
        // documents, and every Wrath payload, count how far it is open, so turn them round.
        (CLUSTER_WINDOW_COVERING, 0x0008) => Some(("position", json!(open_percent(&value)?))),
        (CLUSTER_WINDOW_COVERING, 0x0009) => Some(("tilt", json!(open_percent(&value)?))),
        (CLUSTER_TEMPERATURE, 0x0000) => {
            let raw = value.as_f64()?;
            Some(("temperature", json!(raw / 100.0)))
        }
        (CLUSTER_HUMIDITY, 0x0000) => {
            let raw = value.as_f64()?;
            Some(("humidity", json!(raw / 100.0)))
        }
        (CLUSTER_ILLUMINANCE, 0x0000) => {
            let raw = u16::try_from(value.as_u64()?).ok()?;
            let light = wrath_zigbee::zcl::clusters::Illuminance::new(raw).ok()?;
            Some(("illuminance_lux", json!(light.lux())))
        }
        (CLUSTER_POWER_CONFIGURATION, 0x0021) => {
            let raw = value.as_f64()?;
            Some(("battery", json!((raw / 2.0).clamp(0.0, 100.0))))
        }
        _ => None,
    }
}

/// Turns a ZCL "percent closed" into "percent open", refusing a value outside `0..=100`.
fn open_percent(value: &ZclValue) -> Option<u64> {
    let closed = value.as_u64().filter(|closed| *closed <= 100)?;
    Some(100 - closed)
}

/// Maps a `Thermostat` `SystemMode` enumeration onto its word.
///
/// Only the values this adapter can act on are mapped; anything else yields `None` so no
/// mode is invented.
fn thermostat_mode_word(raw: u64) -> Option<&'static str> {
    match raw {
        0x00 => Some("off"),
        0x01 => Some("auto"),
        0x03 => Some("cool"),
        0x04 => Some("heat"),
        0x07 => Some("fan_only"),
        0x08 => Some("dry"),
        _ => None,
    }
}

/// Maps a `Door Lock` `LockState` enumeration onto its word.
///
/// `0x00` (not fully locked), `0x01` (locked) and `0x02` (unlocked) are mapped; every other
/// value yields `None`, because reporting an unrecognised bolt position as "unlocked" would
/// be a safety-relevant guess.
fn lock_state_word(raw: u64) -> Option<&'static str> {
    match raw {
        0x00 => Some("not_fully_locked"),
        0x01 => Some("locked"),
        0x02 => Some("unlocked"),
        _ => None,
    }
}

/// Maps an `IAS Zone` notification onto the fields it implies for `kind`.
///
/// The primary alarm becomes the kind's own field; tampering and a low battery are reported
/// only when set, so an idle zone produces exactly one field.
#[must_use]
pub fn ias_zone_fields(kind: IasZoneKind, status: IasZoneStatus) -> Vec<(&'static str, Value)> {
    let mut out = Vec::with_capacity(3);
    let alarm = match kind {
        // A contact sensor reports `true` while the two halves touch, which is the inverse of
        // an alarm.
        IasZoneKind::Contact => ("contact", json!(!status.alarm1)),
        IasZoneKind::Motion => ("motion", json!(status.alarm1)),
        IasZoneKind::Leak => ("water_leak", json!(status.alarm1)),
        IasZoneKind::Smoke => ("smoke", json!(status.alarm1)),
        IasZoneKind::Co => ("carbon_monoxide", json!(status.alarm1)),
    };
    out.push(alarm);
    if status.tamper {
        out.push(("tamper", json!(true)));
    }
    if status.battery_low {
        out.push(("battery_low", json!(true)));
    }
    out
}

/// Turns decoded reports into device-state fields.
///
/// Attribute reports contribute whatever [`attribute_field`] models. A zone notification
/// contributes [`ias_zone_fields`] for `zone_kind`, and is dropped when no kind is known.
#[must_use]
pub fn reports_to_fields(
    reports: &[ZclReport],
    zone_kind: Option<IasZoneKind>,
) -> Vec<(&'static str, Value)> {
    let mut out = Vec::with_capacity(reports.len());
    for report in reports {
        match report {
            ZclReport::Attribute(attribute) => {
                if let Some(field) =
                    attribute_field(attribute.cluster, attribute.attribute, attribute.value)
                {
                    out.push(field);
                }
            }
            ZclReport::IasZone(status) => {
                if let Some(kind) = zone_kind {
                    out.extend(ias_zone_fields(kind, *status));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report_frame(records: &[(u16, u8, Vec<u8>)]) -> Vec<u8> {
        let mut frame = vec![0x18, 0x01, COMMAND_REPORT_ATTRIBUTES];
        for (attribute, data_type, value) in records {
            frame.extend_from_slice(&attribute.to_le_bytes());
            frame.push(*data_type);
            frame.extend_from_slice(value);
        }
        frame
    }

    #[test]
    fn report_attributes_reads_every_record() {
        let frame = report_frame(&[
            (0x0000, DATA_TYPE_BOOLEAN, vec![1]),
            (0x0021, DATA_TYPE_UINT8, vec![150]),
        ]);
        let reports = decode_cluster_frame(CLUSTER_POWER_CONFIGURATION, &frame).expect("decode");
        assert_eq!(
            reports,
            vec![
                ZclReport::Attribute(ZclAttributeReport {
                    cluster: CLUSTER_POWER_CONFIGURATION,
                    attribute: 0x0000,
                    data_type: DATA_TYPE_BOOLEAN,
                    value: ZclValue::Boolean(true),
                }),
                ZclReport::Attribute(ZclAttributeReport {
                    cluster: CLUSTER_POWER_CONFIGURATION,
                    attribute: 0x0021,
                    data_type: DATA_TYPE_UINT8,
                    value: ZclValue::Uint8(150),
                }),
            ]
        );
    }

    #[test]
    fn manufacturer_specific_frames_shift_the_body_by_two_bytes() {
        // frame control with the manufacturer bit set, then a two byte manufacturer code.
        let mut frame = vec![0x1C, 0x34, 0x12, 0x07, COMMAND_REPORT_ATTRIBUTES];
        frame.extend_from_slice(&0x0000u16.to_le_bytes());
        frame.push(DATA_TYPE_BOOLEAN);
        frame.push(0);
        let reports = decode_cluster_frame(CLUSTER_ON_OFF, &frame).expect("decode");
        assert_eq!(
            reports,
            vec![ZclReport::Attribute(ZclAttributeReport {
                cluster: CLUSTER_ON_OFF,
                attribute: 0x0000,
                data_type: DATA_TYPE_BOOLEAN,
                value: ZclValue::Boolean(false),
            })]
        );
    }

    #[test]
    fn read_attributes_response_skips_failed_records() {
        let mut frame = vec![0x18, 0x02, COMMAND_READ_ATTRIBUTES_RESPONSE];
        // attribute 0x0000, status 0x00 (success), type uint8, value 7
        frame.extend_from_slice(&0x0000u16.to_le_bytes());
        frame.push(0x00);
        frame.push(DATA_TYPE_UINT8);
        frame.push(7);
        // attribute 0x0001, status 0x86 (unsupported) and no value
        frame.extend_from_slice(&0x0001u16.to_le_bytes());
        frame.push(0x86);

        let reports = decode_cluster_frame(CLUSTER_LEVEL_CONTROL, &frame).expect("decode");
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports[0],
            ZclReport::Attribute(ZclAttributeReport {
                cluster: CLUSTER_LEVEL_CONTROL,
                attribute: 0x0000,
                data_type: DATA_TYPE_UINT8,
                value: ZclValue::Uint8(7),
            })
        );
    }

    #[test]
    fn ias_zone_notification_decodes_its_status_bits() {
        // cluster-specific frame: frame type 1, command 0x00.
        let mut frame = vec![0x19, 0x03, COMMAND_IAS_ZONE_STATUS_CHANGE];
        frame.extend_from_slice(&0x0009u16.to_le_bytes()); // alarm1 + battery low
        frame.push(0x00); // extended status
        frame.push(0x01); // zone id
        frame.extend_from_slice(&0x0000u16.to_le_bytes()); // delay

        let reports = decode_cluster_frame(CLUSTER_IAS_ZONE, &frame).expect("decode");
        assert_eq!(
            reports,
            vec![ZclReport::IasZone(IasZoneStatus {
                status: 0x0009,
                alarm1: true,
                alarm2: false,
                tamper: false,
                battery_low: true,
            })]
        );

        let fields = ias_zone_fields(
            IasZoneKind::Contact,
            IasZoneStatus {
                status: 0x0009,
                alarm1: true,
                alarm2: false,
                tamper: false,
                battery_low: true,
            },
        );
        assert_eq!(
            fields,
            vec![("contact", json!(false)), ("battery_low", json!(true))]
        );
    }

    #[test]
    fn unsupported_and_malformed_frames_are_errors() {
        assert_eq!(
            decode_cluster_frame(CLUSTER_ON_OFF, &[]),
            Err(ZclError::HeaderTooShort { actual: 0 })
        );
        assert_eq!(
            decode_cluster_frame(CLUSTER_ON_OFF, &[0x18, 0x01]),
            Err(ZclError::HeaderTooShort { actual: 2 })
        );
        // A cluster-specific command on a cluster that is not the IAS Zone.
        assert!(matches!(
            decode_cluster_frame(CLUSTER_ON_OFF, &[0x19, 0x01, 0x00]),
            Err(ZclError::UnsupportedCommand { .. })
        ));
        // A profile-wide command this decoder does not model.
        assert!(matches!(
            decode_cluster_frame(CLUSTER_ON_OFF, &[0x18, 0x01, 0x02]),
            Err(ZclError::UnsupportedCommand { .. })
        ));
        // A reserved frame type.
        assert!(matches!(
            decode_cluster_frame(CLUSTER_ON_OFF, &[0x1A, 0x01, COMMAND_REPORT_ATTRIBUTES]),
            Err(ZclError::UnsupportedCommand { frame_type: 2, .. })
        ));
    }

    #[test]
    fn truncated_values_and_unknown_types_are_errors() {
        let mut truncated = vec![0x18, 0x01, COMMAND_REPORT_ATTRIBUTES];
        truncated.extend_from_slice(&0x0000u16.to_le_bytes());
        truncated.push(DATA_TYPE_UINT16);
        truncated.push(0x01);
        assert_eq!(
            decode_cluster_frame(CLUSTER_ILLUMINANCE, &truncated),
            Err(ZclError::TruncatedValue {
                data_type: DATA_TYPE_UINT16,
                needed: 2,
                available: 1,
            })
        );

        let mut unknown = vec![0x18, 0x01, COMMAND_REPORT_ATTRIBUTES];
        unknown.extend_from_slice(&0x0000u16.to_le_bytes());
        unknown.push(0x42); // a character string, which is not modelled
        unknown.push(0x00);
        assert_eq!(
            decode_cluster_frame(CLUSTER_ILLUMINANCE, &unknown),
            Err(ZclError::UnknownDataType { data_type: 0x42 })
        );

        let mut trailing = vec![0x18, 0x01, COMMAND_REPORT_ATTRIBUTES];
        trailing.extend_from_slice(&0x0000u16.to_le_bytes());
        trailing.push(DATA_TYPE_BOOLEAN);
        trailing.push(1);
        trailing.push(0x00);
        assert_eq!(
            decode_cluster_frame(CLUSTER_ON_OFF, &trailing),
            Err(ZclError::TrailingBytes { count: 1 })
        );
    }

    #[test]
    fn oversized_frames_and_record_floods_are_rejected() {
        let oversized = vec![0u8; MAX_FRAME_BYTES + 1];
        assert_eq!(
            decode_cluster_frame(CLUSTER_ON_OFF, &oversized),
            Err(ZclError::FrameTooLong {
                limit: MAX_FRAME_BYTES,
                actual: MAX_FRAME_BYTES + 1,
            })
        );

        let records: Vec<(u16, u8, Vec<u8>)> = (0..=MAX_REPORTS as u16)
            .map(|index| (index, DATA_TYPE_BOOLEAN, vec![1]))
            .collect();
        let frame = report_frame(&records);
        assert_eq!(
            decode_cluster_frame(CLUSTER_ON_OFF, &frame),
            Err(ZclError::TooManyReports { limit: MAX_REPORTS })
        );
    }

    #[test]
    fn cluster_ids_are_the_zcl_library_ones() {
        // ZCL Closures: 0x0100 Shade Configuration, 0x0101 Door Lock, 0x0102 Window
        // Covering, 0x0103 Barrier Control.
        assert_eq!(CLUSTER_DOOR_LOCK, 0x0101);
        assert_eq!(CLUSTER_WINDOW_COVERING, 0x0102);
    }

    #[test]
    fn a_window_covering_counts_how_far_it_is_open() {
        // ZCL counts lift and tilt as percent *closed*: 0 is fully open.
        assert_eq!(
            attribute_field(CLUSTER_WINDOW_COVERING, 0x0008, ZclValue::Uint8(0)),
            Some(("position", json!(100)))
        );
        assert_eq!(
            attribute_field(CLUSTER_WINDOW_COVERING, 0x0008, ZclValue::Uint8(70)),
            Some(("position", json!(30)))
        );
        assert_eq!(
            attribute_field(CLUSTER_WINDOW_COVERING, 0x0009, ZclValue::Uint8(100)),
            Some(("tilt", json!(0)))
        );
        assert_eq!(
            attribute_field(CLUSTER_WINDOW_COVERING, 0x0008, ZclValue::Uint8(0xFF)),
            None,
            "an out-of-range report is not a position"
        );
    }

    #[test]
    fn color_and_light_measurements_use_zcl_units() {
        for (attr, key, expected) in [(0, "hue", 180.0), (1, "saturation", 0.5)] {
            assert_eq!(
                attribute_field(CLUSTER_COLOR_CONTROL, attr, ZclValue::Uint8(127)),
                Some((key, json!(expected)))
            );
        }
        assert_eq!(
            attribute_field(CLUSTER_COLOR_CONTROL, 4, ZclValue::Uint16(16384)),
            Some(("color_y", json!(0.25)))
        );
        let lux = |raw| attribute_field(CLUSTER_ILLUMINANCE, 0, ZclValue::Uint16(raw));
        assert_eq!(lux(10001), Some(("illuminance_lux", json!(10.0))));
        assert_eq!(lux(0), Some(("illuminance_lux", json!(0.0))));
        assert_eq!(lux(u16::MAX), None);
    }

    #[test]
    fn attribute_fields_scale_and_refuse_unknown_enumerations() {
        assert_eq!(
            attribute_field(CLUSTER_ON_OFF, 0x0000, ZclValue::Boolean(true)),
            Some(("state", json!("ON")))
        );
        assert_eq!(
            attribute_field(CLUSTER_TEMPERATURE, 0x0000, ZclValue::Int16(2150)),
            Some(("temperature", json!(21.5)))
        );
        assert_eq!(
            attribute_field(CLUSTER_HUMIDITY, 0x0000, ZclValue::Uint16(4567)),
            Some(("humidity", json!(45.67)))
        );
        assert_eq!(
            attribute_field(CLUSTER_POWER_CONFIGURATION, 0x0021, ZclValue::Uint8(150)),
            Some(("battery", json!(75.0)))
        );
        assert_eq!(
            attribute_field(CLUSTER_COLOR_CONTROL, 0x0003, ZclValue::Uint16(32768)),
            Some(("color_x", json!(0.5)))
        );
        assert_eq!(
            attribute_field(CLUSTER_DOOR_LOCK, 0x0000, ZclValue::Uint8(0x01)),
            Some(("lock_state", json!("locked")))
        );
        // An unrecognised bolt position never becomes a word.
        assert_eq!(
            attribute_field(CLUSTER_DOOR_LOCK, 0x0000, ZclValue::Uint8(0x09)),
            None
        );
        // An unmodelled cluster or attribute yields nothing.
        assert_eq!(
            attribute_field(CLUSTER_ON_OFF, 0x4003, ZclValue::Uint8(1)),
            None
        );
        // A non-finite float is not a reading.
        assert_eq!(
            attribute_field(CLUSTER_TEMPERATURE, 0x0000, ZclValue::Single(f32::NAN)),
            None
        );
    }

    #[test]
    fn decoding_is_a_pure_function_of_the_bytes() {
        let frame = report_frame(&[(0x0000, DATA_TYPE_BOOLEAN, vec![1])]);
        let first = decode_cluster_frame(CLUSTER_ON_OFF, &frame).expect("decode");
        let second = decode_cluster_frame(CLUSTER_ON_OFF, &frame).expect("decode");
        assert_eq!(first, second);
        assert_eq!(
            reports_to_fields(&first, None),
            vec![("state", json!("ON"))]
        );
    }
}
