//! The Zigbee Cluster Library: frame header, data types and global commands.
//!
//! A ZCL frame is `frame control | [manufacturer code] | transaction sequence | command | payload`.
//! Global ("profile-wide") commands such as Read Attributes and Report Attributes are decoded
//! here into [`GlobalCommand`]; cluster-specific commands and typed attribute views for the
//! core home clusters live in [`clusters`].

pub mod clusters;

use crate::ids::{AttributeId, CommandId, IdError};
use crate::wire::{put_u16_le, put_u32_le, Reader};

/// The most records one global command may carry.
pub const MAX_RECORDS: usize = 64;
/// The longest ZCL string, in bytes (`0xFF` is the "no value" length).
pub const MAX_STRING_LEN: usize = 254;

/// Why bytes are not a valid ZCL frame or value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ZclError {
    /// The frame or a field ended early.
    #[error("{0} is truncated")]
    Truncated(&'static str),
    /// Bytes were left after the last field.
    #[error("{what} has {extra} trailing bytes")]
    TrailingBytes {
        /// What was being parsed.
        what: &'static str,
        /// How many bytes were left.
        extra: usize,
    },
    /// Reserved frame-control bits or frame type were set.
    #[error("frame control {0:#04x} uses reserved bits")]
    ReservedFrameControl(u8),
    /// A data type this crate does not decode.
    #[error("unsupported ZCL data type {0:#04x}")]
    UnsupportedType(u8),
    /// A string longer than 254 bytes.
    #[error("string of {0} bytes exceeds 254")]
    StringTooLong(usize),
    /// A character string that is not UTF-8.
    #[error("character string is not UTF-8")]
    InvalidUtf8,
    /// A boolean byte other than 0, 1 or 0xFF.
    #[error("boolean byte {0:#04x} is not 0x00, 0x01 or 0xFF")]
    BadBool(u8),
    /// A list that must not be empty was empty.
    #[error("{0} is empty")]
    Empty(&'static str),
    /// A list with more than [`MAX_RECORDS`] entries.
    #[error("{0} has too many records")]
    TooMany(&'static str),
    /// A value had a different type than its attribute or field requires.
    #[error("expected type {expected:#04x}, found {found:#04x}")]
    TypeMismatch {
        /// Required type code.
        expected: u8,
        /// Carried type code.
        found: u8,
    },
    /// A value outside the range its field allows.
    #[error("{what} value {value} is out of range")]
    OutOfRange {
        /// The field.
        what: &'static str,
        /// The value.
        value: i64,
    },
    /// A command this crate does not decode for that cluster.
    #[error("command {command:#04x} is not decoded for cluster {cluster:#06x}")]
    UnknownCommand {
        /// Cluster.
        cluster: u16,
        /// Command.
        command: u8,
    },
    /// The frame is not the kind the caller asked for.
    #[error("frame is not a {0} frame")]
    WrongFrameType(&'static str),
    /// An identifier failed to parse.
    #[error(transparent)]
    Id(#[from] IdError),
}

pub(crate) fn truncated(what: &'static str) -> impl Fn() -> ZclError {
    move || ZclError::Truncated(what)
}

pub(crate) fn finish(reader: Reader<'_>, what: &'static str) -> Result<(), ZclError> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err(ZclError::TrailingBytes {
            what,
            extra: reader.remaining(),
        })
    }
}

/// A ZCL status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ZclStatus(pub u8);

impl ZclStatus {
    /// Success.
    pub const SUCCESS: ZclStatus = ZclStatus(0x00);
    /// Generic failure.
    pub const FAILURE: ZclStatus = ZclStatus(0x01);
    /// Not authorized.
    pub const NOT_AUTHORIZED: ZclStatus = ZclStatus(0x7E);
    /// Malformed command.
    pub const MALFORMED_COMMAND: ZclStatus = ZclStatus(0x80);
    /// Unsupported command.
    pub const UNSUP_COMMAND: ZclStatus = ZclStatus(0x81);
    /// Unsupported attribute.
    pub const UNSUPPORTED_ATTRIBUTE: ZclStatus = ZclStatus(0x86);
    /// Invalid value.
    pub const INVALID_VALUE: ZclStatus = ZclStatus(0x87);
    /// Read-only attribute.
    pub const READ_ONLY: ZclStatus = ZclStatus(0x88);
    /// Invalid data type.
    pub const INVALID_DATA_TYPE: ZclStatus = ZclStatus(0x8D);

    /// True for success.
    pub const fn is_success(self) -> bool {
        self.0 == 0
    }
}

/// Global or cluster specific.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    /// A profile-wide command (`0b00`).
    Global,
    /// A command defined by the cluster (`0b01`).
    ClusterSpecific,
}

/// Which side of the cluster sent the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZclDirection {
    /// Client to server (a controller commanding a device).
    ClientToServer,
    /// Server to client (a device reporting or answering).
    ServerToClient,
}

/// The ZCL frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZclHeader {
    /// Global or cluster specific.
    pub frame_type: FrameType,
    /// Present for manufacturer-specific commands.
    pub manufacturer_code: Option<u16>,
    /// Direction.
    pub direction: ZclDirection,
    /// The sender does not want a Default Response.
    pub disable_default_response: bool,
    /// Transaction sequence number.
    pub tsn: u8,
    /// Command id.
    pub command: CommandId,
}

impl ZclHeader {
    /// The frame-control byte.
    pub fn frame_control(&self) -> u8 {
        let frame_type = match self.frame_type {
            FrameType::Global => 0x00,
            FrameType::ClusterSpecific => 0x01,
        };
        let manufacturer = if self.manufacturer_code.is_some() {
            0x04
        } else {
            0x00
        };
        let direction = match self.direction {
            ZclDirection::ClientToServer => 0x00,
            ZclDirection::ServerToClient => 0x08,
        };
        let no_default = if self.disable_default_response {
            0x10
        } else {
            0x00
        };
        frame_type | manufacturer | direction | no_default
    }
}

/// A ZCL frame: header plus the undecoded command payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZclFrame {
    /// Header.
    pub header: ZclHeader,
    /// Command payload.
    pub payload: Vec<u8>,
}

impl ZclFrame {
    /// Decodes a frame from an APS payload.
    pub fn decode(bytes: &[u8]) -> Result<ZclFrame, ZclError> {
        let mut r = Reader::new(bytes);
        let t = truncated("ZCL header");
        let control = r.u8().ok_or_else(&t)?;
        if control & 0xE2 != 0 {
            return Err(ZclError::ReservedFrameControl(control));
        }
        let frame_type = if control & 0x01 == 0 {
            FrameType::Global
        } else {
            FrameType::ClusterSpecific
        };
        let manufacturer_code = if control & 0x04 != 0 {
            Some(r.u16_le().ok_or_else(&t)?)
        } else {
            None
        };
        let header = ZclHeader {
            frame_type,
            manufacturer_code,
            direction: if control & 0x08 == 0 {
                ZclDirection::ClientToServer
            } else {
                ZclDirection::ServerToClient
            },
            disable_default_response: control & 0x10 != 0,
            tsn: r.u8().ok_or_else(&t)?,
            command: CommandId::new(r.u8().ok_or_else(&t)?),
        };
        Ok(ZclFrame {
            header,
            payload: r.rest().to_vec(),
        })
    }

    /// Encodes the frame.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.header.frame_control()];
        if let Some(code) = self.header.manufacturer_code {
            put_u16_le(&mut out, code);
        }
        out.push(self.header.tsn);
        out.push(self.header.command.get());
        out.extend_from_slice(&self.payload);
        out
    }

    /// A global command frame.
    pub fn global(
        tsn: u8,
        direction: ZclDirection,
        command: &GlobalCommand,
    ) -> Result<ZclFrame, ZclError> {
        Ok(ZclFrame {
            header: ZclHeader {
                frame_type: FrameType::Global,
                manufacturer_code: None,
                direction,
                disable_default_response: matches!(direction, ZclDirection::ServerToClient),
                tsn,
                command: command.command_id(),
            },
            payload: command.encode_payload()?,
        })
    }

    /// Decodes the payload as a global command.
    pub fn global_command(&self) -> Result<GlobalCommand, ZclError> {
        if self.header.frame_type != FrameType::Global {
            return Err(ZclError::WrongFrameType("global"));
        }
        GlobalCommand::decode(self.header.command, &self.payload)
    }
}

/// The ZCL data types this crate decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZclDataType {
    /// `0x10`.
    Bool,
    /// `0x18`.
    Bitmap8,
    /// `0x19`.
    Bitmap16,
    /// `0x20`.
    Uint8,
    /// `0x21`.
    Uint16,
    /// `0x23`.
    Uint32,
    /// `0x28`.
    Int8,
    /// `0x29`.
    Int16,
    /// `0x2B`.
    Int32,
    /// `0x30`.
    Enum8,
    /// `0x31`.
    Enum16,
    /// `0x41`.
    OctetString,
    /// `0x42`.
    CharString,
    /// `0xF0`.
    IeeeAddress,
}

impl ZclDataType {
    const TABLE: [(ZclDataType, u8); 14] = [
        (ZclDataType::Bool, 0x10),
        (ZclDataType::Bitmap8, 0x18),
        (ZclDataType::Bitmap16, 0x19),
        (ZclDataType::Uint8, 0x20),
        (ZclDataType::Uint16, 0x21),
        (ZclDataType::Uint32, 0x23),
        (ZclDataType::Int8, 0x28),
        (ZclDataType::Int16, 0x29),
        (ZclDataType::Int32, 0x2B),
        (ZclDataType::Enum8, 0x30),
        (ZclDataType::Enum16, 0x31),
        (ZclDataType::OctetString, 0x41),
        (ZclDataType::CharString, 0x42),
        (ZclDataType::IeeeAddress, 0xF0),
    ];

    /// The type code.
    pub fn code(self) -> u8 {
        Self::TABLE
            .iter()
            .find(|(t, _)| *t == self)
            .map_or(0xFF, |(_, c)| *c)
    }

    /// Parses a type code.
    pub fn from_code(code: u8) -> Result<Self, ZclError> {
        Self::TABLE
            .iter()
            .find(|(_, c)| *c == code)
            .map(|(t, _)| *t)
            .ok_or(ZclError::UnsupportedType(code))
    }

    /// Analog types carry a reportable-change field in Configure Reporting.
    pub fn is_analog(self) -> bool {
        matches!(
            self,
            ZclDataType::Uint8
                | ZclDataType::Uint16
                | ZclDataType::Uint32
                | ZclDataType::Int8
                | ZclDataType::Int16
                | ZclDataType::Int32
        )
    }
}

/// A character string of at most 254 UTF-8 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CharString(String);

impl CharString {
    /// Parses a string length.
    pub fn new(text: String) -> Result<Self, ZclError> {
        if text.len() > MAX_STRING_LEN {
            Err(ZclError::StringTooLong(text.len()))
        } else {
            Ok(CharString(text))
        }
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An octet string of at most 254 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OctetString(Vec<u8>);

impl OctetString {
    /// Parses a length.
    pub fn new(bytes: Vec<u8>) -> Result<Self, ZclError> {
        if bytes.len() > MAX_STRING_LEN {
            Err(ZclError::StringTooLong(bytes.len()))
        } else {
            Ok(OctetString(bytes))
        }
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A typed ZCL value. Numeric "invalid" sentinels (such as `0xFF` for `uint8`) are kept raw
/// here; the cluster views in [`clusters`] interpret them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ZclValue {
    /// `None` is the `0xFF` non-value.
    Bool(Option<bool>),
    /// 8-bit bitmap.
    Bitmap8(u8),
    /// 16-bit bitmap.
    Bitmap16(u16),
    /// Unsigned 8-bit.
    Uint8(u8),
    /// Unsigned 16-bit.
    Uint16(u16),
    /// Unsigned 32-bit.
    Uint32(u32),
    /// Signed 8-bit.
    Int8(i8),
    /// Signed 16-bit.
    Int16(i16),
    /// Signed 32-bit.
    Int32(i32),
    /// 8-bit enumeration.
    Enum8(u8),
    /// 16-bit enumeration.
    Enum16(u16),
    /// `None` is the `0xFF`-length non-value.
    OctetString(Option<OctetString>),
    /// `None` is the `0xFF`-length non-value.
    CharString(Option<CharString>),
    /// A 64-bit IEEE address, raw (it may legitimately be all zeros, "unset").
    IeeeAddress(u64),
}

impl ZclValue {
    /// The value's data type.
    pub fn data_type(&self) -> ZclDataType {
        match self {
            ZclValue::Bool(_) => ZclDataType::Bool,
            ZclValue::Bitmap8(_) => ZclDataType::Bitmap8,
            ZclValue::Bitmap16(_) => ZclDataType::Bitmap16,
            ZclValue::Uint8(_) => ZclDataType::Uint8,
            ZclValue::Uint16(_) => ZclDataType::Uint16,
            ZclValue::Uint32(_) => ZclDataType::Uint32,
            ZclValue::Int8(_) => ZclDataType::Int8,
            ZclValue::Int16(_) => ZclDataType::Int16,
            ZclValue::Int32(_) => ZclDataType::Int32,
            ZclValue::Enum8(_) => ZclDataType::Enum8,
            ZclValue::Enum16(_) => ZclDataType::Enum16,
            ZclValue::OctetString(_) => ZclDataType::OctetString,
            ZclValue::CharString(_) => ZclDataType::CharString,
            ZclValue::IeeeAddress(_) => ZclDataType::IeeeAddress,
        }
    }

    /// Reads a value of type `ty`.
    pub(crate) fn read(r: &mut Reader<'_>, ty: ZclDataType) -> Result<ZclValue, ZclError> {
        let t = truncated("ZCL value");
        Ok(match ty {
            ZclDataType::Bool => match r.u8().ok_or_else(&t)? {
                0x00 => ZclValue::Bool(Some(false)),
                0x01 => ZclValue::Bool(Some(true)),
                0xFF => ZclValue::Bool(None),
                other => return Err(ZclError::BadBool(other)),
            },
            ZclDataType::Bitmap8 => ZclValue::Bitmap8(r.u8().ok_or_else(&t)?),
            ZclDataType::Bitmap16 => ZclValue::Bitmap16(r.u16_le().ok_or_else(&t)?),
            ZclDataType::Uint8 => ZclValue::Uint8(r.u8().ok_or_else(&t)?),
            ZclDataType::Uint16 => ZclValue::Uint16(r.u16_le().ok_or_else(&t)?),
            ZclDataType::Uint32 => ZclValue::Uint32(r.u32_le().ok_or_else(&t)?),
            ZclDataType::Int8 => ZclValue::Int8(r.i8().ok_or_else(&t)?),
            ZclDataType::Int16 => ZclValue::Int16(r.i16_le().ok_or_else(&t)?),
            ZclDataType::Int32 => ZclValue::Int32(r.i32_le().ok_or_else(&t)?),
            ZclDataType::Enum8 => ZclValue::Enum8(r.u8().ok_or_else(&t)?),
            ZclDataType::Enum16 => ZclValue::Enum16(r.u16_le().ok_or_else(&t)?),
            ZclDataType::OctetString => ZclValue::OctetString(match r.u8().ok_or_else(&t)? {
                0xFF => None,
                len => Some(OctetString::new(
                    r.take(usize::from(len)).ok_or_else(&t)?.to_vec(),
                )?),
            }),
            ZclDataType::CharString => ZclValue::CharString(match r.u8().ok_or_else(&t)? {
                0xFF => None,
                len => {
                    let bytes = r.take(usize::from(len)).ok_or_else(&t)?;
                    let text = core::str::from_utf8(bytes).map_err(|_| ZclError::InvalidUtf8)?;
                    Some(CharString::new(text.to_owned())?)
                }
            }),
            ZclDataType::IeeeAddress => {
                ZclValue::IeeeAddress(r.array::<8>().map(u64::from_le_bytes).ok_or_else(&t)?)
            }
        })
    }

    /// Appends the value (without its type code).
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        match self {
            ZclValue::Bool(v) => out.push(match v {
                Some(false) => 0x00,
                Some(true) => 0x01,
                None => 0xFF,
            }),
            ZclValue::Bitmap8(v) | ZclValue::Uint8(v) | ZclValue::Enum8(v) => out.push(*v),
            ZclValue::Bitmap16(v) | ZclValue::Uint16(v) | ZclValue::Enum16(v) => {
                put_u16_le(out, *v)
            }
            ZclValue::Uint32(v) => put_u32_le(out, *v),
            ZclValue::Int8(v) => out.extend_from_slice(&v.to_le_bytes()),
            ZclValue::Int16(v) => out.extend_from_slice(&v.to_le_bytes()),
            ZclValue::Int32(v) => out.extend_from_slice(&v.to_le_bytes()),
            ZclValue::OctetString(v) => write_string(out, v.as_ref().map(OctetString::as_bytes)),
            ZclValue::CharString(v) => write_string(out, v.as_ref().map(|s| s.as_str().as_bytes())),
            ZclValue::IeeeAddress(v) => out.extend_from_slice(&v.to_le_bytes()),
        }
    }
}

fn write_string(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
    match bytes.and_then(|b| u8::try_from(b.len()).ok().map(|len| (len, b))) {
        Some((len, b)) => {
            out.push(len);
            out.extend_from_slice(b);
        }
        None => out.push(0xFF),
    }
}

/// An attribute and its value, as in Report Attributes and Write Attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeRecord {
    /// Attribute.
    pub id: AttributeId,
    /// Value.
    pub value: ZclValue,
}

/// One record of a Read Attributes Response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadAttributeResult {
    /// The attribute was read.
    Value(AttributeRecord),
    /// The attribute could not be read.
    Failed {
        /// Attribute.
        id: AttributeId,
        /// Why.
        status: ZclStatus,
    },
}

/// One record of a Write Attributes Response. A single success record without an attribute
/// means every write succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteAttributeStatus {
    /// Result.
    pub status: ZclStatus,
    /// The attribute, for failures.
    pub id: Option<AttributeId>,
}

/// One record of Configure Reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportingConfig {
    /// Direction `0x00`: the device should report this attribute.
    Send {
        /// Attribute.
        id: AttributeId,
        /// Its data type.
        data_type: ZclDataType,
        /// Shortest gap between reports, seconds.
        min_interval: u16,
        /// Longest gap between reports, seconds (`0xFFFF` disables periodic reports).
        max_interval: u16,
        /// For analog types: the change that triggers a report.
        reportable_change: Option<ZclValue>,
    },
    /// Direction `0x01`: the receiver should expect reports within `timeout` seconds.
    Expect {
        /// Attribute.
        id: AttributeId,
        /// Seconds.
        timeout: u16,
    },
}

/// One record of a Configure Reporting Response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigureReportingStatus {
    /// Result.
    pub status: ZclStatus,
    /// Direction and attribute, for failures.
    pub attribute: Option<(u8, AttributeId)>,
}

/// A profile-wide ZCL command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GlobalCommand {
    /// `0x00` Read Attributes.
    ReadAttributes(Vec<AttributeId>),
    /// `0x01` Read Attributes Response.
    ReadAttributesResponse(Vec<ReadAttributeResult>),
    /// `0x02` Write Attributes.
    WriteAttributes(Vec<AttributeRecord>),
    /// `0x04` Write Attributes Response.
    WriteAttributesResponse(Vec<WriteAttributeStatus>),
    /// `0x06` Configure Reporting.
    ConfigureReporting(Vec<ReportingConfig>),
    /// `0x07` Configure Reporting Response.
    ConfigureReportingResponse(Vec<ConfigureReportingStatus>),
    /// `0x0A` Report Attributes.
    ReportAttributes(Vec<AttributeRecord>),
    /// `0x0B` Default Response.
    DefaultResponse {
        /// The command answered.
        command: CommandId,
        /// Its result.
        status: ZclStatus,
    },
}

const READ_ATTRIBUTES: u8 = 0x00;
const READ_ATTRIBUTES_RESPONSE: u8 = 0x01;
const WRITE_ATTRIBUTES: u8 = 0x02;
const WRITE_ATTRIBUTES_RESPONSE: u8 = 0x04;
const CONFIGURE_REPORTING: u8 = 0x06;
const CONFIGURE_REPORTING_RESPONSE: u8 = 0x07;
const REPORT_ATTRIBUTES: u8 = 0x0A;
const DEFAULT_RESPONSE: u8 = 0x0B;

fn read_records<T>(
    r: &mut Reader<'_>,
    what: &'static str,
    mut one: impl FnMut(&mut Reader<'_>) -> Result<T, ZclError>,
) -> Result<Vec<T>, ZclError> {
    let mut records = Vec::new();
    while !r.is_empty() {
        if records.len() >= MAX_RECORDS {
            return Err(ZclError::TooMany(what));
        }
        records.push(one(r)?);
    }
    if records.is_empty() {
        return Err(ZclError::Empty(what));
    }
    Ok(records)
}

fn check_count(len: usize, what: &'static str) -> Result<(), ZclError> {
    if len == 0 {
        Err(ZclError::Empty(what))
    } else if len > MAX_RECORDS {
        Err(ZclError::TooMany(what))
    } else {
        Ok(())
    }
}

fn read_attribute_record(r: &mut Reader<'_>) -> Result<AttributeRecord, ZclError> {
    let t = truncated("attribute record");
    let id = AttributeId::new(r.u16_le().ok_or_else(&t)?);
    let ty = ZclDataType::from_code(r.u8().ok_or_else(&t)?)?;
    Ok(AttributeRecord {
        id,
        value: ZclValue::read(r, ty)?,
    })
}

fn write_attribute_record(out: &mut Vec<u8>, record: &AttributeRecord) {
    put_u16_le(out, record.id.get());
    out.push(record.value.data_type().code());
    record.value.write(out);
}

impl GlobalCommand {
    /// The command id.
    pub fn command_id(&self) -> CommandId {
        CommandId::new(match self {
            GlobalCommand::ReadAttributes(_) => READ_ATTRIBUTES,
            GlobalCommand::ReadAttributesResponse(_) => READ_ATTRIBUTES_RESPONSE,
            GlobalCommand::WriteAttributes(_) => WRITE_ATTRIBUTES,
            GlobalCommand::WriteAttributesResponse(_) => WRITE_ATTRIBUTES_RESPONSE,
            GlobalCommand::ConfigureReporting(_) => CONFIGURE_REPORTING,
            GlobalCommand::ConfigureReportingResponse(_) => CONFIGURE_REPORTING_RESPONSE,
            GlobalCommand::ReportAttributes(_) => REPORT_ATTRIBUTES,
            GlobalCommand::DefaultResponse { .. } => DEFAULT_RESPONSE,
        })
    }

    /// Decodes a global command payload.
    pub fn decode(command: CommandId, payload: &[u8]) -> Result<GlobalCommand, ZclError> {
        let mut r = Reader::new(payload);
        let decoded = match command.get() {
            READ_ATTRIBUTES => {
                GlobalCommand::ReadAttributes(read_records(&mut r, "Read Attributes", |r| {
                    r.u16_le()
                        .map(AttributeId::new)
                        .ok_or(ZclError::Truncated("attribute id"))
                })?)
            }
            READ_ATTRIBUTES_RESPONSE => GlobalCommand::ReadAttributesResponse(read_records(
                &mut r,
                "Read Attributes Response",
                |r| {
                    let t = truncated("read attribute status record");
                    let id = AttributeId::new(r.u16_le().ok_or_else(&t)?);
                    let status = ZclStatus(r.u8().ok_or_else(&t)?);
                    if !status.is_success() {
                        return Ok(ReadAttributeResult::Failed { id, status });
                    }
                    let ty = ZclDataType::from_code(r.u8().ok_or_else(&t)?)?;
                    Ok(ReadAttributeResult::Value(AttributeRecord {
                        id,
                        value: ZclValue::read(r, ty)?,
                    }))
                },
            )?),
            WRITE_ATTRIBUTES => GlobalCommand::WriteAttributes(read_records(
                &mut r,
                "Write Attributes",
                read_attribute_record,
            )?),
            WRITE_ATTRIBUTES_RESPONSE => {
                if payload == [0x00] {
                    return Ok(GlobalCommand::WriteAttributesResponse(vec![
                        WriteAttributeStatus {
                            status: ZclStatus::SUCCESS,
                            id: None,
                        },
                    ]));
                }
                GlobalCommand::WriteAttributesResponse(read_records(
                    &mut r,
                    "Write Attributes Response",
                    |r| {
                        let t = truncated("write attribute status record");
                        Ok(WriteAttributeStatus {
                            status: ZclStatus(r.u8().ok_or_else(&t)?),
                            id: Some(AttributeId::new(r.u16_le().ok_or_else(&t)?)),
                        })
                    },
                )?)
            }
            CONFIGURE_REPORTING => GlobalCommand::ConfigureReporting(read_records(
                &mut r,
                "Configure Reporting",
                |r| {
                    let t = truncated("reporting configuration record");
                    let direction = r.u8().ok_or_else(&t)?;
                    let id = AttributeId::new(r.u16_le().ok_or_else(&t)?);
                    match direction {
                        0x00 => {
                            let data_type = ZclDataType::from_code(r.u8().ok_or_else(&t)?)?;
                            let min_interval = r.u16_le().ok_or_else(&t)?;
                            let max_interval = r.u16_le().ok_or_else(&t)?;
                            let reportable_change = if data_type.is_analog() {
                                Some(ZclValue::read(r, data_type)?)
                            } else {
                                None
                            };
                            Ok(ReportingConfig::Send {
                                id,
                                data_type,
                                min_interval,
                                max_interval,
                                reportable_change,
                            })
                        }
                        0x01 => Ok(ReportingConfig::Expect {
                            id,
                            timeout: r.u16_le().ok_or_else(&t)?,
                        }),
                        other => Err(ZclError::OutOfRange {
                            what: "reporting direction",
                            value: i64::from(other),
                        }),
                    }
                },
            )?),
            CONFIGURE_REPORTING_RESPONSE => {
                if payload == [0x00] {
                    return Ok(GlobalCommand::ConfigureReportingResponse(vec![
                        ConfigureReportingStatus {
                            status: ZclStatus::SUCCESS,
                            attribute: None,
                        },
                    ]));
                }
                GlobalCommand::ConfigureReportingResponse(read_records(
                    &mut r,
                    "Configure Reporting Response",
                    |r| {
                        let t = truncated("configure reporting status record");
                        let status = ZclStatus(r.u8().ok_or_else(&t)?);
                        let direction = r.u8().ok_or_else(&t)?;
                        let id = AttributeId::new(r.u16_le().ok_or_else(&t)?);
                        Ok(ConfigureReportingStatus {
                            status,
                            attribute: Some((direction, id)),
                        })
                    },
                )?)
            }
            REPORT_ATTRIBUTES => GlobalCommand::ReportAttributes(read_records(
                &mut r,
                "Report Attributes",
                read_attribute_record,
            )?),
            DEFAULT_RESPONSE => {
                let t = truncated("Default Response");
                GlobalCommand::DefaultResponse {
                    command: CommandId::new(r.u8().ok_or_else(&t)?),
                    status: ZclStatus(r.u8().ok_or_else(&t)?),
                }
            }
            other => {
                return Err(ZclError::UnknownCommand {
                    cluster: 0xFFFF,
                    command: other,
                })
            }
        };
        finish(r, "global command")?;
        Ok(decoded)
    }

    /// Encodes the command payload.
    pub fn encode_payload(&self) -> Result<Vec<u8>, ZclError> {
        let mut out = Vec::new();
        match self {
            GlobalCommand::ReadAttributes(ids) => {
                check_count(ids.len(), "Read Attributes")?;
                for id in ids {
                    put_u16_le(&mut out, id.get());
                }
            }
            GlobalCommand::ReadAttributesResponse(records) => {
                check_count(records.len(), "Read Attributes Response")?;
                for record in records {
                    match record {
                        ReadAttributeResult::Value(rec) => {
                            put_u16_le(&mut out, rec.id.get());
                            out.push(ZclStatus::SUCCESS.0);
                            out.push(rec.value.data_type().code());
                            rec.value.write(&mut out);
                        }
                        ReadAttributeResult::Failed { id, status } => {
                            put_u16_le(&mut out, id.get());
                            out.push(status.0);
                        }
                    }
                }
            }
            GlobalCommand::WriteAttributes(records) | GlobalCommand::ReportAttributes(records) => {
                check_count(records.len(), "attribute records")?;
                for record in records {
                    write_attribute_record(&mut out, record);
                }
            }
            GlobalCommand::WriteAttributesResponse(records) => {
                check_count(records.len(), "Write Attributes Response")?;
                for record in records {
                    out.push(record.status.0);
                    if let Some(id) = record.id {
                        put_u16_le(&mut out, id.get());
                    }
                }
            }
            GlobalCommand::ConfigureReporting(records) => {
                check_count(records.len(), "Configure Reporting")?;
                for record in records {
                    match record {
                        ReportingConfig::Send {
                            id,
                            data_type,
                            min_interval,
                            max_interval,
                            reportable_change,
                        } => {
                            out.push(0x00);
                            put_u16_le(&mut out, id.get());
                            out.push(data_type.code());
                            put_u16_le(&mut out, *min_interval);
                            put_u16_le(&mut out, *max_interval);
                            match (data_type.is_analog(), reportable_change) {
                                (true, Some(change)) if change.data_type() == *data_type => {
                                    change.write(&mut out)
                                }
                                (true, Some(change)) => {
                                    return Err(ZclError::TypeMismatch {
                                        expected: data_type.code(),
                                        found: change.data_type().code(),
                                    })
                                }
                                (true, None) => {
                                    return Err(ZclError::Empty("analog reportable change"))
                                }
                                (false, _) => {}
                            }
                        }
                        ReportingConfig::Expect { id, timeout } => {
                            out.push(0x01);
                            put_u16_le(&mut out, id.get());
                            put_u16_le(&mut out, *timeout);
                        }
                    }
                }
            }
            GlobalCommand::ConfigureReportingResponse(records) => {
                check_count(records.len(), "Configure Reporting Response")?;
                for record in records {
                    out.push(record.status.0);
                    if let Some((direction, id)) = record.attribute {
                        out.push(direction);
                        put_u16_le(&mut out, id.get());
                    }
                }
            }
            GlobalCommand::DefaultResponse { command, status } => {
                out.push(command.get());
                out.push(status.0);
            }
        }
        Ok(out)
    }
}
