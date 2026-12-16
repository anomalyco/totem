//! Clean-room minimal Protobuf wire codec plus the ESPHome Native API messages
//! this Adapter speaks.
//!
//! Message identifiers and field numbers follow the published ESPHome Native API
//! message schema (a specification, not copied implementation): see
//! <https://github.com/esphome/esphome/blob/dev/esphome/components/api/api.proto>
//! and <https://esphome.io/components/api.html>.
//! Only the subset needed for state aggregation and actuation is implemented.
//!
//! Every decoder is total: malformed varints, truncated length-delimited fields,
//! unsupported wire types, oversized fields and unknown fields are handled without
//! panicking. Unknown fields are skipped by wire type so newer firmware can add
//! fields without breaking this Adapter.
//!
//! Floats arriving from the network are decoded as raw `f32` and validated by the
//! caller (`is_finite`, range bounds) before they become Wrath Facts.

use wrath_adapter_sdk::{SdkError, SdkResult};

mod entities;

pub use entities::*;

/// Maximum accepted length of a single length-delimited Protobuf field (1 MiB).
pub const MAX_PROTO_FIELD_BYTES: usize = 1024 * 1024;

/// Highest valid Protobuf field number (2^29 - 1), as required by the wire format.
pub const MAX_FIELD_NUMBER: u32 = (1 << 29) - 1;

/// ESPHome Native API message identifiers.
///
/// These are the wire identifiers used in the plaintext `msg_type` varint and in
/// the encrypted `msg_type` header. They are stable protocol constants.
pub mod msg {
    /// `HelloRequest` (client to node).
    pub const HELLO_REQUEST: u32 = 1;
    /// `HelloResponse` (node to client).
    pub const HELLO_RESPONSE: u32 = 2;
    /// `ConnectRequest` (client to node).
    pub const CONNECT_REQUEST: u32 = 3;
    /// `ConnectResponse` (node to client).
    pub const CONNECT_RESPONSE: u32 = 4;
    /// `DisconnectRequest` (either direction).
    pub const DISCONNECT_REQUEST: u32 = 5;
    /// `DisconnectResponse` (either direction).
    pub const DISCONNECT_RESPONSE: u32 = 6;
    /// `PingRequest` (either direction).
    pub const PING_REQUEST: u32 = 7;
    /// `PingResponse` (either direction).
    pub const PING_RESPONSE: u32 = 8;
    /// `DeviceInfoRequest` (client to node).
    pub const DEVICE_INFO_REQUEST: u32 = 9;
    /// `DeviceInfoResponse` (node to client).
    pub const DEVICE_INFO_RESPONSE: u32 = 10;
    /// `ListEntitiesRequest` (client to node).
    pub const LIST_ENTITIES_REQUEST: u32 = 11;
    /// `ListEntitiesBinarySensorResponse` (node to client).
    pub const LIST_ENTITIES_BINARY_SENSOR_RESPONSE: u32 = 12;
    /// `ListEntitiesCoverResponse` (node to client).
    pub const LIST_ENTITIES_COVER_RESPONSE: u32 = 13;
    /// `ListEntitiesLightResponse` (node to client).
    pub const LIST_ENTITIES_LIGHT_RESPONSE: u32 = 15;
    /// `ListEntitiesSensorResponse` (node to client).
    pub const LIST_ENTITIES_SENSOR_RESPONSE: u32 = 16;
    /// `ListEntitiesSwitchResponse` (node to client).
    pub const LIST_ENTITIES_SWITCH_RESPONSE: u32 = 17;
    /// `ListEntitiesDoneResponse` (node to client).
    pub const LIST_ENTITIES_DONE_RESPONSE: u32 = 19;
    /// `SubscribeStatesRequest` (client to node).
    pub const SUBSCRIBE_STATES_REQUEST: u32 = 20;
    /// `BinarySensorStateResponse` (node to client).
    pub const BINARY_SENSOR_STATE_RESPONSE: u32 = 21;
    /// `CoverStateResponse` (node to client).
    pub const COVER_STATE_RESPONSE: u32 = 22;
    /// `LightStateResponse` (node to client).
    pub const LIGHT_STATE_RESPONSE: u32 = 24;
    /// `SensorStateResponse` (node to client).
    pub const SENSOR_STATE_RESPONSE: u32 = 25;
    /// `SwitchStateResponse` (node to client).
    pub const SWITCH_STATE_RESPONSE: u32 = 26;
    /// `CoverCommandRequest` (client to node).
    pub const COVER_COMMAND_REQUEST: u32 = 30;
    /// `LightCommandRequest` (client to node).
    pub const LIGHT_COMMAND_REQUEST: u32 = 32;
    /// `SwitchCommandRequest` (client to node).
    pub const SWITCH_COMMAND_REQUEST: u32 = 33;
    /// `ListEntitiesClimateResponse` (node to client).
    pub const LIST_ENTITIES_CLIMATE_RESPONSE: u32 = 46;
    /// `ClimateStateResponse` (node to client).
    pub const CLIMATE_STATE_RESPONSE: u32 = 47;
    /// `ClimateCommandRequest` (client to node).
    pub const CLIMATE_COMMAND_REQUEST: u32 = 48;
    /// `ListEntitiesButtonResponse` (node to client).
    pub const LIST_ENTITIES_BUTTON_RESPONSE: u32 = 61;
    /// `ButtonCommandRequest` (client to node).
    pub const BUTTON_COMMAND_REQUEST: u32 = 62;
    /// `ListEntitiesFanResponse` (node to client).
    pub const LIST_ENTITIES_FAN_RESPONSE: u32 = 14;
    /// `ListEntitiesTextSensorResponse` (node to client).
    pub const LIST_ENTITIES_TEXT_SENSOR_RESPONSE: u32 = 18;
    /// `FanStateResponse` (node to client).
    pub const FAN_STATE_RESPONSE: u32 = 23;
    /// `TextSensorStateResponse` (node to client).
    pub const TEXT_SENSOR_STATE_RESPONSE: u32 = 27;
    /// `FanCommandRequest` (client to node).
    pub const FAN_COMMAND_REQUEST: u32 = 31;
    /// `ListEntitiesNumberResponse` (node to client).
    pub const LIST_ENTITIES_NUMBER_RESPONSE: u32 = 49;
    /// `NumberStateResponse` (node to client).
    pub const NUMBER_STATE_RESPONSE: u32 = 50;
    /// `NumberCommandRequest` (client to node).
    pub const NUMBER_COMMAND_REQUEST: u32 = 51;
    /// `ListEntitiesSelectResponse` (node to client).
    pub const LIST_ENTITIES_SELECT_RESPONSE: u32 = 52;
    /// `SelectStateResponse` (node to client).
    pub const SELECT_STATE_RESPONSE: u32 = 53;
    /// `SelectCommandRequest` (client to node).
    pub const SELECT_COMMAND_REQUEST: u32 = 54;
    /// `ListEntitiesSirenResponse` (node to client).
    pub const LIST_ENTITIES_SIREN_RESPONSE: u32 = 55;
    /// `SirenStateResponse` (node to client).
    pub const SIREN_STATE_RESPONSE: u32 = 56;
    /// `SirenCommandRequest` (client to node).
    pub const SIREN_COMMAND_REQUEST: u32 = 57;
    /// `ListEntitiesLockResponse` (node to client).
    pub const LIST_ENTITIES_LOCK_RESPONSE: u32 = 58;
    /// `LockStateResponse` (node to client).
    pub const LOCK_STATE_RESPONSE: u32 = 59;
    /// `LockCommandRequest` (client to node).
    pub const LOCK_COMMAND_REQUEST: u32 = 60;
    /// `ListEntitiesValveResponse` (node to client).
    pub const LIST_ENTITIES_VALVE_RESPONSE: u32 = 109;
    /// `ValveStateResponse` (node to client).
    pub const VALVE_STATE_RESPONSE: u32 = 110;
    /// `ValveCommandRequest` (client to node).
    pub const VALVE_COMMAND_REQUEST: u32 = 111;
}

/// Protobuf wire types understood by this codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireType {
    /// Base-128 varint.
    Varint = 0,
    /// 64-bit little-endian fixed value.
    Fixed64 = 1,
    /// Length-delimited bytes (strings, messages, packed repeated fields).
    LengthDelimited = 2,
    /// 32-bit little-endian fixed value.
    Fixed32 = 5,
}

/// A decoded field value, borrowed from the frame buffer where possible.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FieldValue<'a> {
    /// Varint field.
    Varint(u64),
    /// 64-bit fixed field.
    Fixed64(u64),
    /// Length-delimited field (borrowed slice).
    LengthDelimited(&'a [u8]),
    /// 32-bit fixed field.
    Fixed32(u32),
}

/// A decoded Protobuf field.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Field<'a> {
    /// Field number from the tag.
    pub number: u32,
    /// Decoded value.
    pub value: FieldValue<'a>,
}

impl<'a> Field<'a> {
    /// Returns the value as `u32`, saturating at `u32::MAX`.
    pub fn as_u32(&self) -> u32 {
        match self.value {
            FieldValue::Varint(v) => u32::try_from(v).unwrap_or(u32::MAX),
            FieldValue::Fixed32(v) => v,
            FieldValue::Fixed64(v) => u32::try_from(v).unwrap_or(u32::MAX),
            FieldValue::LengthDelimited(_) => 0,
        }
    }

    /// Returns the value as `bool` (`0` is false, anything else is true).
    pub fn as_bool(&self) -> bool {
        match self.value {
            FieldValue::Varint(v) => v != 0,
            FieldValue::Fixed32(v) => v != 0,
            FieldValue::Fixed64(v) => v != 0,
            FieldValue::LengthDelimited(_) => false,
        }
    }

    /// Returns the value as `f32` from a fixed32 field, or `None` when the field
    /// does not carry a float payload.
    pub fn as_f32(&self) -> Option<f32> {
        match self.value {
            FieldValue::Fixed32(bits) => Some(f32::from_bits(bits)),
            _ => None,
        }
    }

    /// Returns the value as a UTF-8 string, replacing invalid sequences.
    ///
    /// Node names and object ids are attacker-controlled strings; lossy decoding
    /// keeps discovery alive while downstream Path sanitisation removes anything
    /// unsafe.
    pub fn as_str_lossy(&self) -> String {
        match self.value {
            FieldValue::LengthDelimited(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            FieldValue::Varint(v) => v.to_string(),
            _ => String::new(),
        }
    }

    /// Returns the value as raw bytes.
    pub fn as_bytes(&self) -> &'a [u8] {
        match self.value {
            FieldValue::LengthDelimited(bytes) => bytes,
            _ => &[],
        }
    }
}

/// Encodes `value` as a base-128 varint.
pub fn encode_varint_u64(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Encodes `value` as a base-128 varint.
pub fn encode_varint_u32(value: u32, out: &mut Vec<u8>) {
    encode_varint_u64(u64::from(value), out);
}

/// Returns the encoded length of `value` as a varint.
pub fn varint_len_u64(value: u64) -> usize {
    let mut len = 1;
    let mut rest = value >> 7;
    while rest != 0 {
        len += 1;
        rest >>= 7;
    }
    len
}

/// Returns the encoded length of `value` as a varint.
pub fn varint_len_u32(value: u32) -> usize {
    varint_len_u64(u64::from(value))
}

/// Decodes a varint of at most 10 bytes into a `u64`.
///
/// Rejects truncated input and values that overflow 64 bits (a tenth byte above
/// `0x01`), returning [`SdkError::Protocol`] instead of panicking.
pub fn decode_varint_u64(buf: &[u8]) -> SdkResult<(u64, usize)> {
    let mut value: u64 = 0;
    for i in 0..10 {
        let byte = *buf.get(i).ok_or_else(|| {
            SdkError::Protocol("truncated varint: buffer ended mid-varint".to_string())
        })?;
        if i == 9 && byte > 0x01 {
            return Err(SdkError::Protocol(
                "varint overflow: more than 64 bits".to_string(),
            ));
        }
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err(SdkError::Protocol(
        "varint overflow: unterminated after 10 bytes".to_string(),
    ))
}

/// Decodes a varint of at most 5 bytes into a `u32`.
///
/// This cap keeps frame headers and message identifiers small and rejects
/// non-canonical or overflowing encodings before any allocation happens.
pub fn decode_varint_u32(buf: &[u8]) -> SdkResult<(u32, usize)> {
    let mut value: u32 = 0;
    for i in 0..5 {
        let byte = *buf.get(i).ok_or_else(|| {
            SdkError::Protocol("truncated varint: buffer ended mid-varint".to_string())
        })?;
        if i == 4 && byte > 0x0f {
            return Err(SdkError::Protocol(
                "varint overflow: more than 32 bits".to_string(),
            ));
        }
        value |= u32::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err(SdkError::Protocol(
        "varint overflow: unterminated after 5 bytes".to_string(),
    ))
}

/// Streaming-friendly `u32` varint decode.
///
/// Returns `Ok(None)` when the buffer simply ends before the varint terminates
/// (more bytes may still arrive), and an error when the varint is structurally
/// invalid or too long.
pub fn try_decode_varint_u32_prefix(buf: &[u8]) -> SdkResult<Option<(u32, usize)>> {
    let mut value: u32 = 0;
    for i in 0..5 {
        let Some(&byte) = buf.get(i) else {
            // The buffer ends before the varint terminates; more bytes may arrive.
            return Ok(None);
        };
        if i == 4 && byte > 0x0f {
            return Err(SdkError::Protocol(
                "varint overflow: more than 32 bits".to_string(),
            ));
        }
        value |= u32::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(Some((value, i + 1)));
        }
    }
    Err(SdkError::Protocol(
        "varint overflow: unterminated after 5 bytes".to_string(),
    ))
}

fn write_tag(field: u32, wire: WireType, out: &mut Vec<u8>) {
    debug_assert!(field > 0 && field <= MAX_FIELD_NUMBER);
    encode_varint_u32((field << 3) | wire as u32, out);
}

/// Appends a `uint32` varint field.
pub fn encode_uint32_field(field: u32, value: u32, out: &mut Vec<u8>) {
    write_tag(field, WireType::Varint, out);
    encode_varint_u32(value, out);
}

/// Appends an `int32` varint field (two's complement, 10 bytes for negatives).
pub fn encode_int32_field(field: u32, value: i32, out: &mut Vec<u8>) {
    write_tag(field, WireType::Varint, out);
    encode_varint_u64(i64::from(value) as u64, out);
}

/// Appends a `bool` varint field.
pub fn encode_bool_field(field: u32, value: bool, out: &mut Vec<u8>) {
    encode_uint32_field(field, u32::from(value), out);
}

/// Appends a `float` (fixed32) field.
pub fn encode_float_field(field: u32, value: f32, out: &mut Vec<u8>) {
    write_tag(field, WireType::Fixed32, out);
    out.extend_from_slice(&value.to_bits().to_le_bytes());
}

/// Appends a `fixed32` field.
pub fn encode_fixed32_field(field: u32, value: u32, out: &mut Vec<u8>) {
    write_tag(field, WireType::Fixed32, out);
    out.extend_from_slice(&value.to_le_bytes());
}

/// Appends a `string` field.
pub fn encode_string_field(field: u32, value: &str, out: &mut Vec<u8>) {
    write_tag(field, WireType::LengthDelimited, out);
    encode_varint_u32(value.len() as u32, out);
    out.extend_from_slice(value.as_bytes());
}

/// Appends a `bytes` field.
pub fn encode_bytes_field(field: u32, value: &[u8], out: &mut Vec<u8>) {
    write_tag(field, WireType::LengthDelimited, out);
    encode_varint_u32(value.len() as u32, out);
    out.extend_from_slice(value);
}

/// Appends an embedded message field.
pub fn encode_message_field(field: u32, body: &[u8], out: &mut Vec<u8>) {
    encode_bytes_field(field, body, out);
}

/// Appends a packed repeated `uint32` field.
pub fn encode_packed_u32_field(field: u32, values: &[u32], out: &mut Vec<u8>) {
    if values.is_empty() {
        return;
    }
    let mut packed = Vec::with_capacity(values.len() * 2);
    for value in values {
        encode_varint_u32(*value, &mut packed);
    }
    encode_bytes_field(field, &packed, out);
}

/// Cursor-style Protobuf decoder over a complete frame payload.
pub struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    /// Creates a decoder over `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Returns `true` when every byte has been consumed.
    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// Reads the next field, or `None` at end of buffer.
    pub fn next_field(&mut self) -> SdkResult<Option<Field<'a>>> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }

        let (tag, tag_len) = decode_varint_u32(&self.buf[self.pos..])?;
        self.pos += tag_len;

        let number = tag >> 3;
        let wire = tag & 0x07;
        if number == 0 || number > MAX_FIELD_NUMBER {
            return Err(SdkError::Protocol(format!(
                "invalid protobuf field number {number}"
            )));
        }

        let value = match wire {
            0 => {
                let (value, len) = decode_varint_u64(&self.buf[self.pos..])?;
                self.pos += len;
                FieldValue::Varint(value)
            }
            1 => {
                let end = self.pos.checked_add(8).ok_or_else(|| {
                    SdkError::Protocol("protobuf fixed64 length overflow".to_string())
                })?;
                if end > self.buf.len() {
                    return Err(SdkError::Protocol(
                        "truncated protobuf fixed64 field".to_string(),
                    ));
                }
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&self.buf[self.pos..end]);
                self.pos = end;
                FieldValue::Fixed64(u64::from_le_bytes(bytes))
            }
            2 => {
                let (len, len_len) = decode_varint_u64(&self.buf[self.pos..])?;
                self.pos += len_len;
                let len = usize::try_from(len).map_err(|_| {
                    SdkError::Protocol("protobuf length does not fit usize".to_string())
                })?;
                if len > MAX_PROTO_FIELD_BYTES {
                    return Err(SdkError::PayloadTooLarge {
                        limit: MAX_PROTO_FIELD_BYTES,
                        actual: Some(len),
                    });
                }
                let end = self
                    .pos
                    .checked_add(len)
                    .ok_or_else(|| SdkError::Protocol("protobuf length overflow".to_string()))?;
                if end > self.buf.len() {
                    return Err(SdkError::Protocol(
                        "truncated protobuf length-delimited field".to_string(),
                    ));
                }
                let slice = &self.buf[self.pos..end];
                self.pos = end;
                FieldValue::LengthDelimited(slice)
            }
            5 => {
                let end = self.pos.checked_add(4).ok_or_else(|| {
                    SdkError::Protocol("protobuf fixed32 length overflow".to_string())
                })?;
                if end > self.buf.len() {
                    return Err(SdkError::Protocol(
                        "truncated protobuf fixed32 field".to_string(),
                    ));
                }
                let mut bytes = [0u8; 4];
                bytes.copy_from_slice(&self.buf[self.pos..end]);
                self.pos = end;
                FieldValue::Fixed32(u32::from_le_bytes(bytes))
            }
            other => {
                return Err(SdkError::Protocol(format!(
                    "unsupported protobuf wire type {other} (groups are not supported)"
                )))
            }
        };

        Ok(Some(Field { number, value }))
    }
}

/// Appends a repeated `uint32` value, accepting both packed and unpacked encodings.
fn push_repeated_u32(field: &Field<'_>, out: &mut Vec<u32>) -> SdkResult<()> {
    match field.value {
        FieldValue::Varint(value) => out.push(u32::try_from(value).unwrap_or(u32::MAX)),
        FieldValue::LengthDelimited(bytes) => {
            // Packed repeated enums/varints are a bare sequence of varints, not fields.
            let mut rest = bytes;
            while !rest.is_empty() {
                let (value, consumed) = decode_varint_u32(rest)?;
                out.push(value);
                rest = &rest[consumed..];
            }
        }
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Handshake and node metadata messages
// ---------------------------------------------------------------------------

/// `HelloRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HelloRequest {
    /// Free-form client description (for example `"wrath"`).
    pub client_info: String,
    /// Major protocol version the client speaks.
    pub api_version_major: u32,
    /// Minor protocol version the client speaks.
    pub api_version_minor: u32,
}

impl HelloRequest {
    /// Encodes this request.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.client_info.is_empty() {
            encode_string_field(1, &self.client_info, &mut out);
        }
        if self.api_version_major != 0 {
            encode_uint32_field(2, self.api_version_major, &mut out);
        }
        if self.api_version_minor != 0 {
            encode_uint32_field(3, self.api_version_minor, &mut out);
        }
        out
    }
}

/// `HelloResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HelloResponse {
    /// Major protocol version the node speaks.
    pub api_version_major: u32,
    /// Minor protocol version the node speaks.
    pub api_version_minor: u32,
    /// Node firmware description, for example `"2026.11.0"`.
    pub server_info: String,
    /// Node hostname.
    pub name: String,
}

impl HelloResponse {
    /// Decodes a `HelloResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.api_version_major = field.as_u32(),
                2 => out.api_version_minor = field.as_u32(),
                3 => out.server_info = field.as_str_lossy(),
                4 => out.name = field.as_str_lossy(),
                _ => {}
            }
        }
        Ok(out)
    }
}

/// `ConnectRequest`.
///
/// The legacy plaintext password field is deliberately never populated: modern
/// ESPHome nodes authenticate the session with a Noise pre-shared key, and this
/// Adapter refuses to put a password on an unencrypted transport.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectRequest;

impl ConnectRequest {
    /// Encodes an empty `ConnectRequest`.
    pub fn encode(&self) -> Vec<u8> {
        Vec::new()
    }
}

/// `ConnectResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectResponse {
    /// `true` when the node rejected the connection because a password is required.
    pub invalid_password: bool,
}

impl ConnectResponse {
    /// Decodes a `ConnectResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            if field.number == 1 {
                out.invalid_password = field.as_bool();
            }
        }
        Ok(out)
    }
}

/// `DeviceInfoResponse` subset used for `esphome.node_info@1`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Node hostname (`App.set_name()`).
    pub name: String,
    /// Friendly display name.
    pub friendly_name: String,
    /// ESPHome firmware version.
    pub esphome_version: String,
    /// Board model.
    pub model: String,
    /// Manufacturer string.
    pub manufacturer: String,
    /// Suggested area, when the node reports one.
    pub suggested_area: String,
    /// `true` when legacy password authentication is configured.
    pub uses_password: bool,
    /// `true` when the node supports provisioning an API encryption key.
    pub api_encryption_supported: bool,
}

impl DeviceInfo {
    /// Decodes a `DeviceInfoResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.uses_password = field.as_bool(),
                2 => out.name = field.as_str_lossy(),
                4 => out.esphome_version = field.as_str_lossy(),
                6 => out.model = field.as_str_lossy(),
                12 => out.manufacturer = field.as_str_lossy(),
                13 => out.friendly_name = field.as_str_lossy(),
                16 => out.suggested_area = field.as_str_lossy(),
                19 => out.api_encryption_supported = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.uses_password {
            encode_bool_field(1, true, &mut out);
        }
        encode_string_field(2, &self.name, &mut out);
        encode_string_field(4, &self.esphome_version, &mut out);
        encode_string_field(6, &self.model, &mut out);
        if !self.manufacturer.is_empty() {
            encode_string_field(12, &self.manufacturer, &mut out);
        }
        if !self.friendly_name.is_empty() {
            encode_string_field(13, &self.friendly_name, &mut out);
        }
        if !self.suggested_area.is_empty() {
            encode_string_field(16, &self.suggested_area, &mut out);
        }
        if self.api_encryption_supported {
            encode_bool_field(19, true, &mut out);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Entity description messages
// ---------------------------------------------------------------------------

/// Common fields of every `ListEntities*Response`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntityBase {
    /// Stable numeric entity key used by all state and command messages.
    pub key: u32,
    /// Legacy object id.
    pub object_id: String,
    /// Human readable entity name.
    pub name: String,
}

fn decode_entity_base(buf: &[u8]) -> SdkResult<EntityBase> {
    let mut base = EntityBase::default();
    let mut decoder = Decoder::new(buf);
    while let Some(field) = decoder.next_field()? {
        match field.number {
            1 => base.object_id = field.as_str_lossy(),
            2 => {
                if let FieldValue::Fixed32(key) = field.value {
                    base.key = key;
                } else {
                    base.key = field.as_u32();
                }
            }
            3 => base.name = field.as_str_lossy(),
            _ => {}
        }
    }
    Ok(base)
}

fn encode_entity_base(base: &EntityBase, out: &mut Vec<u8>) {
    if !base.object_id.is_empty() {
        encode_string_field(1, &base.object_id, out);
    }
    encode_fixed32_field(2, base.key, out);
    encode_string_field(3, &base.name, out);
}

/// `ListEntitiesLightResponse`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LightInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// Color modes the light advertises.
    pub supported_color_modes: Vec<u32>,
    /// Minimum supported color temperature in mireds.
    pub min_mireds: f32,
    /// Maximum supported color temperature in mireds.
    pub max_mireds: f32,
    /// Legacy brightness capability flag.
    pub legacy_supports_brightness: bool,
    /// Legacy color temperature capability flag.
    pub legacy_supports_color_temperature: bool,
    /// Legacy RGB capability flag (nodes older than API 1.6).
    pub legacy_supports_rgb: bool,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
}

impl LightInfo {
    /// `true` when any advertised color mode (or the legacy flag) carries an RGB channel.
    pub fn supports_rgb(&self) -> bool {
        self.legacy_supports_rgb
            || self
                .supported_color_modes
                .iter()
                .any(|mode| color_mode::has_rgb(*mode))
    }

    /// `true` when any advertised color mode (or the legacy flag) carries a color temperature.
    pub fn supports_color_temperature(&self) -> bool {
        self.legacy_supports_color_temperature
            || self
                .supported_color_modes
                .iter()
                .any(|mode| color_mode::has_color_temperature(*mode))
    }

    /// Decodes a `ListEntitiesLightResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                5 => out.legacy_supports_brightness = field.as_bool(),
                6 => out.legacy_supports_rgb = field.as_bool(),
                8 => out.legacy_supports_color_temperature = field.as_bool(),
                9 => out.min_mireds = field.as_f32().unwrap_or(0.0),
                10 => out.max_mireds = field.as_f32().unwrap_or(0.0),
                12 => push_repeated_u32(&field, &mut out.supported_color_modes)?,
                13 => out.disabled_by_default = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        if self.legacy_supports_brightness {
            encode_bool_field(5, true, &mut out);
        }
        if self.legacy_supports_rgb {
            encode_bool_field(6, true, &mut out);
        }
        if self.legacy_supports_color_temperature {
            encode_bool_field(8, true, &mut out);
        }
        if self.min_mireds > 0.0 {
            encode_float_field(9, self.min_mireds, &mut out);
        }
        if self.max_mireds > 0.0 {
            encode_float_field(10, self.max_mireds, &mut out);
        }
        encode_packed_u32_field(12, &self.supported_color_modes, &mut out);
        if self.disabled_by_default {
            encode_bool_field(13, true, &mut out);
        }
        out
    }
}

/// `ListEntitiesSwitchResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwitchInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// `true` when the node cannot report the real switch state.
    pub assumed_state: bool,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
}

impl SwitchInfo {
    /// Decodes a `ListEntitiesSwitchResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                6 => out.assumed_state = field.as_bool(),
                7 => out.disabled_by_default = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        if self.assumed_state {
            encode_bool_field(6, true, &mut out);
        }
        if self.disabled_by_default {
            encode_bool_field(7, true, &mut out);
        }
        out
    }
}

/// `ListEntitiesSensorResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SensorInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// Unit of measurement as reported by the node (for example `"°C"` or `"%"`).
    pub unit_of_measurement: String,
    /// Number of decimals the node considers meaningful.
    pub accuracy_decimals: i32,
    /// Device class hint (for example `"temperature"` or `"humidity"`).
    pub device_class: String,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
}

impl SensorInfo {
    /// Decodes a `ListEntitiesSensorResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                6 => out.unit_of_measurement = field.as_str_lossy(),
                7 => out.accuracy_decimals = field.as_u32() as i32,
                9 => out.device_class = field.as_str_lossy(),
                12 => out.disabled_by_default = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        if !self.unit_of_measurement.is_empty() {
            encode_string_field(6, &self.unit_of_measurement, &mut out);
        }
        if self.accuracy_decimals != 0 {
            encode_int32_field(7, self.accuracy_decimals, &mut out);
        }
        if !self.device_class.is_empty() {
            encode_string_field(9, &self.device_class, &mut out);
        }
        if self.disabled_by_default {
            encode_bool_field(12, true, &mut out);
        }
        out
    }
}

/// `ListEntitiesBinarySensorResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BinarySensorInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// Device class hint (for example `"motion"` or `"occupancy"`).
    pub device_class: String,
    /// `true` for node health/status binary sensors.
    pub is_status_binary_sensor: bool,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
}

impl BinarySensorInfo {
    /// Decodes a `ListEntitiesBinarySensorResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                5 => out.device_class = field.as_str_lossy(),
                6 => out.is_status_binary_sensor = field.as_bool(),
                7 => out.disabled_by_default = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        if !self.device_class.is_empty() {
            encode_string_field(5, &self.device_class, &mut out);
        }
        if self.is_status_binary_sensor {
            encode_bool_field(6, true, &mut out);
        }
        if self.disabled_by_default {
            encode_bool_field(7, true, &mut out);
        }
        out
    }
}

/// `ListEntitiesCoverResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoverInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// `true` when the node cannot report the real cover state.
    pub assumed_state: bool,
    /// `true` when the cover accepts a position setpoint.
    pub supports_position: bool,
    /// `true` when the cover accepts a tilt setpoint.
    pub supports_tilt: bool,
    /// Device class hint (for example `"garage"` or `"gate"`).
    pub device_class: String,
    /// `true` when the cover accepts a stop command.
    pub supports_stop: bool,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
}

impl CoverInfo {
    /// Decodes a `ListEntitiesCoverResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                5 => out.assumed_state = field.as_bool(),
                6 => out.supports_position = field.as_bool(),
                7 => out.supports_tilt = field.as_bool(),
                8 => out.device_class = field.as_str_lossy(),
                9 => out.disabled_by_default = field.as_bool(),
                12 => out.supports_stop = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        if self.assumed_state {
            encode_bool_field(5, true, &mut out);
        }
        if self.supports_position {
            encode_bool_field(6, true, &mut out);
        }
        if self.supports_tilt {
            encode_bool_field(7, true, &mut out);
        }
        if !self.device_class.is_empty() {
            encode_string_field(8, &self.device_class, &mut out);
        }
        if self.disabled_by_default {
            encode_bool_field(9, true, &mut out);
        }
        if self.supports_stop {
            encode_bool_field(12, true, &mut out);
        }
        out
    }
}

/// `ListEntitiesClimateResponse` subset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClimateInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// Supported climate modes (wire enum values).
    pub supported_modes: Vec<u32>,
    /// `true` when the node reports the current temperature.
    pub supports_current_temperature: bool,
    /// `true` when the node reports an HVAC action.
    pub supports_action: bool,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
}

impl ClimateInfo {
    /// Decodes a `ListEntitiesClimateResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                5 => out.supports_current_temperature = field.as_bool(),
                7 => push_repeated_u32(&field, &mut out.supported_modes)?,
                12 => out.supports_action = field.as_bool(),
                18 => out.disabled_by_default = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        if self.supports_current_temperature {
            encode_bool_field(5, true, &mut out);
        }
        encode_packed_u32_field(7, &self.supported_modes, &mut out);
        if self.supports_action {
            encode_bool_field(12, true, &mut out);
        }
        if self.disabled_by_default {
            encode_bool_field(18, true, &mut out);
        }
        out
    }
}

/// `ListEntitiesButtonResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ButtonInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// Device class hint (for example `"restart"`).
    pub device_class: String,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
}

impl ButtonInfo {
    /// Decodes a `ListEntitiesButtonResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                6 => out.disabled_by_default = field.as_bool(),
                8 => out.device_class = field.as_str_lossy(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        if self.disabled_by_default {
            encode_bool_field(6, true, &mut out);
        }
        if !self.device_class.is_empty() {
            encode_string_field(8, &self.device_class, &mut out);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// State push messages
// ---------------------------------------------------------------------------

/// `SensorStateResponse`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SensorStateUpdate {
    /// Entity key.
    pub key: u32,
    /// Reported value.
    pub state: f32,
    /// `true` when the node has no valid value yet.
    pub missing_state: bool,
}

impl SensorStateUpdate {
    /// Decodes a `SensorStateResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = field.as_f32().unwrap_or(0.0),
                3 => out.missing_state = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_float_field(2, self.state, &mut out);
        if self.missing_state {
            encode_bool_field(3, true, &mut out);
        }
        out
    }
}

/// `BinarySensorStateResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BinarySensorStateUpdate {
    /// Entity key.
    pub key: u32,
    /// Reported active state.
    pub state: bool,
    /// `true` when the node has no valid value yet.
    pub missing_state: bool,
}

impl BinarySensorStateUpdate {
    /// Decodes a `BinarySensorStateResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = field.as_bool(),
                3 => out.missing_state = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_bool_field(2, self.state, &mut out);
        if self.missing_state {
            encode_bool_field(3, true, &mut out);
        }
        out
    }
}

/// `SwitchStateResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwitchStateUpdate {
    /// Entity key.
    pub key: u32,
    /// Reported on/off state.
    pub state: bool,
    /// `true` when the node has no valid value yet.
    pub missing_state: bool,
}

impl SwitchStateUpdate {
    /// Decodes a `SwitchStateResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = field.as_bool(),
                4 => out.missing_state = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_bool_field(2, self.state, &mut out);
        if self.missing_state {
            encode_bool_field(4, true, &mut out);
        }
        out
    }
}

/// `LightStateResponse` subset.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LightStateUpdate {
    /// Entity key.
    pub key: u32,
    /// Reported on/off state.
    pub state: bool,
    /// Normalized brightness in `0.0..=1.0` as reported by the node.
    pub brightness: f32,
    /// Color temperature in mireds (`0.0` when unset).
    pub color_temperature: f32,
    /// Active color mode.
    pub color_mode: u32,
    /// Brightness of the RGB channels in `0.0..=1.0` (`0.0` when unset).
    pub color_brightness: f32,
    /// Red channel in `0.0..=1.0`.
    pub red: f32,
    /// Green channel in `0.0..=1.0`.
    pub green: f32,
    /// Blue channel in `0.0..=1.0`.
    pub blue: f32,
    /// `true` when the node has no valid value yet.
    pub missing_state: bool,
}

impl LightStateUpdate {
    /// Decodes a `LightStateResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = field.as_bool(),
                3 => out.brightness = field.as_f32().unwrap_or(0.0),
                4 => out.red = field.as_f32().unwrap_or(0.0),
                5 => out.green = field.as_f32().unwrap_or(0.0),
                6 => out.blue = field.as_f32().unwrap_or(0.0),
                8 => out.color_temperature = field.as_f32().unwrap_or(0.0),
                10 => out.color_brightness = field.as_f32().unwrap_or(0.0),
                11 => out.color_mode = field.as_u32(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_bool_field(2, self.state, &mut out);
        encode_float_field(3, self.brightness, &mut out);
        if self.red != 0.0 {
            encode_float_field(4, self.red, &mut out);
        }
        if self.green != 0.0 {
            encode_float_field(5, self.green, &mut out);
        }
        if self.blue != 0.0 {
            encode_float_field(6, self.blue, &mut out);
        }
        if self.color_temperature > 0.0 {
            encode_float_field(8, self.color_temperature, &mut out);
        }
        if self.color_brightness != 0.0 {
            encode_float_field(10, self.color_brightness, &mut out);
        }
        if self.color_mode != 0 {
            encode_uint32_field(11, self.color_mode, &mut out);
        }
        out
    }
}

/// `CoverStateResponse` subset.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CoverStateUpdate {
    /// Entity key.
    pub key: u32,
    /// Legacy state enum (`0` open, `1` closed).
    pub legacy_state: Option<u32>,
    /// Normalized position in `0.0..=1.0` (1.0 fully open).
    pub position: Option<f32>,
    /// Normalized tilt in `0.0..=1.0`.
    pub tilt: Option<f32>,
    /// Current operation enum (`0` idle, `1` opening, `2` closing).
    pub current_operation: Option<u32>,
}

impl CoverStateUpdate {
    /// Decodes a `CoverStateResponse` payload.
    ///
    /// proto3 omits zero-valued scalars, so a node reporting a fully closed,
    /// idle cover sends only its key. `position` and `current_operation`
    /// therefore default to `0.0` and `IDLE` when absent, and a decoded update
    /// always carries both so the state can be emitted instead of dropped.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.legacy_state = Some(field.as_u32()),
                3 => {
                    out.position = Some(field.as_f32().unwrap_or(0.0));
                }
                4 => {
                    if let Some(value) = field.as_f32() {
                        out.tilt = Some(value);
                    }
                }
                5 => out.current_operation = Some(field.as_u32()),
                _ => {}
            }
        }
        if out.position.is_none() {
            out.position = Some(0.0);
        }
        if out.current_operation.is_none() {
            out.current_operation = Some(cover_operation::IDLE);
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        if let Some(value) = self.legacy_state {
            encode_uint32_field(2, value, &mut out);
        }
        if let Some(value) = self.position {
            encode_float_field(3, value, &mut out);
        }
        if let Some(value) = self.tilt {
            encode_float_field(4, value, &mut out);
        }
        if let Some(value) = self.current_operation {
            encode_uint32_field(5, value, &mut out);
        }
        out
    }
}

/// `ClimateStateResponse` subset.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ClimateStateUpdate {
    /// Entity key.
    pub key: u32,
    /// Active mode enum.
    pub mode: Option<u32>,
    /// Current measured temperature in the node's unit.
    pub current_temperature: Option<f32>,
    /// Target temperature in the node's unit.
    pub target_temperature: Option<f32>,
    /// Active HVAC action enum.
    pub action: Option<u32>,
    /// `true` when the node has no valid value yet.
    pub missing_state: bool,
}

impl ClimateStateUpdate {
    /// Decodes a `ClimateStateResponse` payload.
    ///
    /// proto3 omits zero-valued scalars, so `mode = OFF` and `action = OFF`
    /// arrive as absent fields. Both default to `OFF` here, which keeps a
    /// "switched off" node from looking like an unparseable frame. Measured and
    /// target temperatures stay `None` when absent rather than being fabricated
    /// as `0.0`.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.mode = Some(field.as_u32()),
                3 => {
                    if let Some(value) = field.as_f32() {
                        out.current_temperature = Some(value);
                    }
                }
                4 => {
                    if let Some(value) = field.as_f32() {
                        out.target_temperature = Some(value);
                    }
                }
                8 => out.action = Some(field.as_u32()),
                17 => out.missing_state = field.as_bool(),
                _ => {}
            }
        }
        if out.mode.is_none() {
            out.mode = Some(climate_mode::OFF);
        }
        if out.action.is_none() {
            out.action = Some(climate_action::OFF);
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        if let Some(value) = self.mode {
            encode_uint32_field(2, value, &mut out);
        }
        if let Some(value) = self.current_temperature {
            encode_float_field(3, value, &mut out);
        }
        if let Some(value) = self.target_temperature {
            encode_float_field(4, value, &mut out);
        }
        if let Some(value) = self.action {
            encode_uint32_field(8, value, &mut out);
        }
        if self.missing_state {
            encode_bool_field(17, true, &mut out);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Command messages
// ---------------------------------------------------------------------------

/// `SwitchCommandRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchCommand {
    /// Entity key.
    pub key: u32,
    /// Desired on/off state.
    pub state: bool,
}

impl SwitchCommand {
    /// Encodes this command.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_bool_field(2, self.state, &mut out);
        out
    }

    /// Decodes a `SwitchCommandRequest` payload (used by the mock node).
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            key: 0,
            state: false,
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }
}

/// `LightCommandRequest` subset.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LightCommand {
    /// Entity key.
    pub key: u32,
    /// Desired on/off state.
    pub state: Option<bool>,
    /// Desired normalized brightness (`0.0..=1.0`).
    pub brightness: Option<f32>,
    /// Desired color temperature in mireds.
    pub color_temperature_mireds: Option<f32>,
    /// Optional transition length in milliseconds.
    pub transition_length_ms: Option<u32>,
    /// Desired RGB channels, each in `0.0..=1.0`.
    pub rgb: Option<[f32; 3]>,
    /// Desired brightness of the RGB channels in `0.0..=1.0`.
    pub color_brightness: Option<f32>,
    /// Desired color mode.
    pub color_mode: Option<u32>,
}

impl LightCommand {
    /// Encodes this command.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        if let Some(state) = self.state {
            encode_bool_field(2, true, &mut out);
            encode_bool_field(3, state, &mut out);
        }
        if let Some(brightness) = self.brightness {
            encode_bool_field(4, true, &mut out);
            encode_float_field(5, brightness, &mut out);
        }
        if let Some([red, green, blue]) = self.rgb {
            encode_bool_field(6, true, &mut out);
            encode_float_field(7, red, &mut out);
            encode_float_field(8, green, &mut out);
            encode_float_field(9, blue, &mut out);
        }
        if let Some(mireds) = self.color_temperature_mireds {
            encode_bool_field(12, true, &mut out);
            encode_float_field(13, mireds, &mut out);
        }
        if let Some(transition) = self.transition_length_ms {
            encode_bool_field(14, true, &mut out);
            encode_uint32_field(15, transition, &mut out);
        }
        if let Some(color_brightness) = self.color_brightness {
            encode_bool_field(20, true, &mut out);
            encode_float_field(21, color_brightness, &mut out);
        }
        if let Some(mode) = self.color_mode {
            encode_bool_field(22, true, &mut out);
            encode_uint32_field(23, mode, &mut out);
        }
        out
    }

    /// Decodes a `LightCommandRequest` payload (used by the mock node).
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut has_state = false;
        let mut has_brightness = false;
        let mut has_color_temperature = false;
        let mut has_transition = false;
        let mut has_rgb = false;
        let mut has_color_brightness = false;
        let mut has_color_mode = false;
        let mut rgb = [0.0f32; 3];
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => has_state = field.as_bool(),
                3 => out.state = Some(field.as_bool()),
                4 => has_brightness = field.as_bool(),
                5 => out.brightness = field.as_f32(),
                6 => has_rgb = field.as_bool(),
                7 => rgb[0] = field.as_f32().unwrap_or(0.0),
                8 => rgb[1] = field.as_f32().unwrap_or(0.0),
                9 => rgb[2] = field.as_f32().unwrap_or(0.0),
                20 => has_color_brightness = field.as_bool(),
                21 => out.color_brightness = field.as_f32(),
                22 => has_color_mode = field.as_bool(),
                23 => out.color_mode = Some(field.as_u32()),
                12 => has_color_temperature = field.as_bool(),
                13 => out.color_temperature_mireds = field.as_f32(),
                14 => has_transition = field.as_bool(),
                15 => out.transition_length_ms = Some(field.as_u32()),
                _ => {}
            }
        }
        if !has_state {
            out.state = None;
        }
        if !has_brightness {
            out.brightness = None;
        }
        if !has_color_temperature {
            out.color_temperature_mireds = None;
        }
        if !has_transition {
            out.transition_length_ms = None;
        }
        out.rgb = has_rgb.then_some(rgb);
        if !has_color_brightness {
            out.color_brightness = None;
        }
        if !has_color_mode {
            out.color_mode = None;
        }
        Ok(out)
    }
}

/// `CoverCommandRequest` subset.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CoverCommand {
    /// Entity key.
    pub key: u32,
    /// Desired normalized position (`0.0..=1.0`).
    pub position: Option<f32>,
    /// Desired normalized tilt (`0.0..=1.0`).
    pub tilt: Option<f32>,
    /// Send a stop command.
    pub stop: bool,
}

impl CoverCommand {
    /// Encodes this command.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        if let Some(position) = self.position {
            encode_bool_field(4, true, &mut out);
            encode_float_field(5, position, &mut out);
        }
        if let Some(tilt) = self.tilt {
            encode_bool_field(6, true, &mut out);
            encode_float_field(7, tilt, &mut out);
        }
        if self.stop {
            encode_bool_field(8, true, &mut out);
        }
        out
    }

    /// Decodes a `CoverCommandRequest` payload (used by the mock node).
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut has_position = false;
        let mut has_tilt = false;
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                4 => has_position = field.as_bool(),
                5 => out.position = field.as_f32(),
                6 => has_tilt = field.as_bool(),
                7 => out.tilt = field.as_f32(),
                8 => out.stop = field.as_bool(),
                _ => {}
            }
        }
        if !has_position {
            out.position = None;
        }
        if !has_tilt {
            out.tilt = None;
        }
        Ok(out)
    }
}

/// `ClimateCommandRequest` subset.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ClimateCommand {
    /// Entity key.
    pub key: u32,
    /// Desired mode enum.
    pub mode: Option<u32>,
    /// Desired target temperature.
    pub target_temperature: Option<f32>,
}

impl ClimateCommand {
    /// Encodes this command.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        if let Some(mode) = self.mode {
            encode_bool_field(2, true, &mut out);
            encode_uint32_field(3, mode, &mut out);
        }
        if let Some(target) = self.target_temperature {
            encode_bool_field(4, true, &mut out);
            encode_float_field(5, target, &mut out);
        }
        out
    }

    /// Decodes a `ClimateCommandRequest` payload (used by the mock node).
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut has_mode = false;
        let mut has_target = false;
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => has_mode = field.as_bool(),
                3 => out.mode = Some(field.as_u32()),
                4 => has_target = field.as_bool(),
                5 => out.target_temperature = field.as_f32(),
                _ => {}
            }
        }
        if !has_mode {
            out.mode = None;
        }
        if !has_target {
            out.target_temperature = None;
        }
        Ok(out)
    }
}

/// `ButtonCommandRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ButtonCommand {
    /// Entity key.
    pub key: u32,
}

impl ButtonCommand {
    /// Encodes this command.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        out
    }

    /// Decodes a `ButtonCommandRequest` payload (used by the mock node).
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self { key: 0 };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            if field.number == 1 {
                out.key = field.as_u32();
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Protocol enums
// ---------------------------------------------------------------------------

/// ESPHome `ColorMode` wire values used by this Adapter.
pub mod color_mode {
    /// Unknown color mode.
    pub const UNKNOWN: u32 = 0;
    /// Simple on/off light.
    pub const ON_OFF: u32 = 1;
    /// Brightness-only light.
    pub const BRIGHTNESS: u32 = 3;
    /// Brightness plus color temperature light.
    pub const COLOR_TEMPERATURE: u32 = 11;
    /// RGB light.
    pub const RGB: u32 = 35;
    /// RGB plus white channel light.
    pub const RGB_WHITE: u32 = 39;
    /// RGB plus color temperature light.
    pub const RGB_COLOR_TEMPERATURE: u32 = 47;
    /// RGB plus cold and warm white light.
    pub const RGB_COLD_WARM_WHITE: u32 = 51;

    /// `ColorCapability` bit: color temperature.
    pub const CAPABILITY_COLOR_TEMPERATURE: u32 = 8;
    /// `ColorCapability` bit: cold and warm white channels (also a color temperature).
    pub const CAPABILITY_COLD_WARM_WHITE: u32 = 16;
    /// `ColorCapability` bit: RGB channels.
    pub const CAPABILITY_RGB: u32 = 32;

    /// `true` when `mode` carries RGB channels.
    pub fn has_rgb(mode: u32) -> bool {
        mode & CAPABILITY_RGB != 0
    }

    /// `true` when `mode` carries a color temperature.
    pub fn has_color_temperature(mode: u32) -> bool {
        mode & (CAPABILITY_COLOR_TEMPERATURE | CAPABILITY_COLD_WARM_WHITE) != 0
    }
}

/// ESPHome `ClimateMode` wire values.
pub mod climate_mode {
    /// Off.
    pub const OFF: u32 = 0;
    /// Heat/cool.
    pub const HEAT_COOL: u32 = 1;
    /// Cool.
    pub const COOL: u32 = 2;
    /// Heat.
    pub const HEAT: u32 = 3;
    /// Fan only.
    pub const FAN_ONLY: u32 = 4;
    /// Dry.
    pub const DRY: u32 = 5;
    /// Auto.
    pub const AUTO: u32 = 6;

    /// Maps a wire value to a stable Wrath mode string.
    pub fn as_str(value: u32) -> &'static str {
        match value {
            OFF => "off",
            HEAT_COOL => "heat_cool",
            COOL => "cool",
            HEAT => "heat",
            FAN_ONLY => "fan_only",
            DRY => "dry",
            AUTO => "auto",
            _ => "unknown",
        }
    }

    /// Parses a Wrath mode string into a wire value.
    pub fn parse(value: &str) -> Option<u32> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Some(OFF),
            "heat_cool" | "heat-cool" | "heatcool" => Some(HEAT_COOL),
            "auto" => Some(AUTO),
            "cool" => Some(COOL),
            "heat" => Some(HEAT),
            "fan_only" | "fan-only" | "fan" => Some(FAN_ONLY),
            "dry" => Some(DRY),
            _ => None,
        }
    }
}

/// ESPHome `ClimateAction` wire values.
pub mod climate_action {
    /// Off.
    pub const OFF: u32 = 0;
    /// Cooling.
    pub const COOLING: u32 = 2;
    /// Heating.
    pub const HEATING: u32 = 3;
    /// Idle.
    pub const IDLE: u32 = 4;
    /// Drying.
    pub const DRYING: u32 = 5;
    /// Fan.
    pub const FAN: u32 = 6;
    /// Defrosting.
    pub const DEFROSTING: u32 = 7;

    /// Maps a wire value to a stable Wrath action string.
    pub fn as_str(value: u32) -> &'static str {
        match value {
            OFF => "off",
            COOLING => "cooling",
            HEATING => "heating",
            IDLE => "idle",
            DRYING => "drying",
            FAN => "fan",
            DEFROSTING => "defrosting",
            _ => "unknown",
        }
    }
}

/// ESPHome `CoverOperation` wire values.
pub mod cover_operation {
    /// Idle.
    pub const IDLE: u32 = 0;
    /// Opening.
    pub const OPENING: u32 = 1;
    /// Closing.
    pub const CLOSING: u32 = 2;

    /// Maps a wire value to a stable Wrath action string.
    pub fn as_str(value: u32) -> &'static str {
        match value {
            OPENING => "opening",
            CLOSING => "closing",
            _ => "idle",
        }
    }
}

/// ESPHome `LegacyCoverState` wire values.
pub mod legacy_cover_state {
    /// Open.
    pub const OPEN: u32 = 0;
    /// Closed.
    pub const CLOSED: u32 = 1;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_u64_roundtrip_covers_boundaries() {
        for value in [
            0u64,
            1,
            127,
            128,
            300,
            16_383,
            16_384,
            u64::from(u32::MAX),
            u64::MAX / 2,
            u64::MAX - 1,
            u64::MAX,
        ] {
            let mut buf = Vec::new();
            encode_varint_u64(value, &mut buf);
            assert_eq!(buf.len(), varint_len_u64(value));
            let (decoded, consumed) = decode_varint_u64(&buf).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(consumed, buf.len());
        }
    }

    #[test]
    fn varint_u32_roundtrip_and_length_cap() {
        for value in [0u32, 1, 127, 128, 16_383, 16_384, u32::MAX] {
            let mut buf = Vec::new();
            encode_varint_u32(value, &mut buf);
            assert!(buf.len() <= 5);
            let (decoded, consumed) = decode_varint_u32(&buf).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(consumed, buf.len());
        }

        // Six bytes for a u32 is always invalid.
        let overlong = [0xffu8, 0xff, 0xff, 0xff, 0xff, 0x01];
        assert!(decode_varint_u32(&overlong).is_err());

        // Five bytes carrying more than 32 bits must overflow cleanly.
        let overflowing = [0xffu8, 0xff, 0xff, 0xff, 0x1f];
        assert!(decode_varint_u32(&overflowing).is_err());
    }

    #[test]
    fn truncated_and_overlong_varints_are_rejected() {
        assert!(decode_varint_u64(&[]).is_err());
        assert!(decode_varint_u64(&[0x80]).is_err());
        assert!(decode_varint_u32(&[0x80, 0x80]).is_err());

        // Ten continuation bytes overflow u64.
        let ten = [0xffu8; 10];
        assert!(decode_varint_u64(&ten).is_err());

        // Eleventh byte present but value already overflows.
        let mut eleven = vec![0xffu8; 10];
        eleven.push(0x01);
        assert!(decode_varint_u64(&eleven).is_err());
    }

    #[test]
    fn streaming_prefix_decode_waits_for_more_bytes() {
        assert_eq!(try_decode_varint_u32_prefix(&[0x80]).unwrap(), None);
        assert_eq!(
            try_decode_varint_u32_prefix(&[0x80, 0x01]).unwrap(),
            Some((128, 2))
        );
        assert!(try_decode_varint_u32_prefix(&[0xff; 5]).is_err());
    }

    #[test]
    fn float_and_string_fields_roundtrip() {
        let mut buf = Vec::new();
        encode_float_field(1, 21.5, &mut buf);
        encode_string_field(2, "living room", &mut buf);
        encode_bool_field(3, true, &mut buf);

        let mut decoder = Decoder::new(&buf);
        let f1 = decoder.next_field().unwrap().unwrap();
        assert_eq!(f1.number, 1);
        assert_eq!(f1.as_f32(), Some(21.5));
        let f2 = decoder.next_field().unwrap().unwrap();
        assert_eq!(f2.as_str_lossy(), "living room");
        let f3 = decoder.next_field().unwrap().unwrap();
        assert!(f3.as_bool());
        assert!(decoder.next_field().unwrap().is_none());
    }

    #[test]
    fn unknown_fields_are_skipped_by_wire_type() {
        let mut buf = Vec::new();
        encode_uint32_field(1, 7, &mut buf);
        encode_bytes_field(99, b"future field", &mut buf);
        encode_fixed32_field(100, 0xdead_beef, &mut buf);
        encode_string_field(2, "name", &mut buf);

        let mut decoder = Decoder::new(&buf);
        let mut seen = Vec::new();
        while let Some(field) = decoder.next_field().unwrap() {
            if field.number == 1 {
                seen.push(field.as_u32());
            }
            if field.number == 2 {
                seen.push(u32::from(field.as_str_lossy() == "name"));
            }
        }
        assert_eq!(seen, vec![7, 1]);
    }

    #[test]
    fn malformed_length_delimited_and_wire_types_are_rejected() {
        // Tag for field 1, wire type 2 (length-delimited) then a length larger than
        // the remaining payload.
        let truncated = [0x0au8, 0x10, 0x01];
        assert!(Decoder::new(&truncated).next_field().is_err());

        // Field 1, wire type 3 (start group) is unsupported.
        let group = [0x0bu8, 0x00];
        assert!(Decoder::new(&group).next_field().is_err());

        // Field number zero is invalid.
        let zero_field = [0x00u8, 0x01];
        assert!(Decoder::new(&zero_field).next_field().is_err());

        // Truncated fixed32.
        let short_fixed = [0x0du8, 0x01, 0x02];
        assert!(Decoder::new(&short_fixed).next_field().is_err());

        // Oversized declared length is rejected before allocating.
        let mut huge = Vec::new();
        encode_varint_u32((1 << 3) | 2, &mut huge);
        encode_varint_u64((MAX_PROTO_FIELD_BYTES as u64) + 1, &mut huge);
        assert!(Decoder::new(&huge).next_field().is_err());
    }

    #[test]
    fn device_info_roundtrip() {
        let info = DeviceInfo {
            name: "attic-node".to_string(),
            friendly_name: "Attic Node".to_string(),
            esphome_version: "2026.11.0".to_string(),
            model: "esp32dev".to_string(),
            manufacturer: "Example".to_string(),
            suggested_area: "Attic".to_string(),
            uses_password: false,
            api_encryption_supported: true,
        };
        let decoded = DeviceInfo::decode(&info.encode()).unwrap();
        assert_eq!(decoded, info);
    }

    #[test]
    fn entity_info_roundtrip_for_every_supported_kind() {
        let base = EntityBase {
            key: 0x1234_5678,
            object_id: "living-room-lamp".to_string(),
            name: "Living Room Lamp".to_string(),
        };

        let light = LightInfo {
            base: base.clone(),
            supported_color_modes: vec![color_mode::BRIGHTNESS, color_mode::COLOR_TEMPERATURE],
            min_mireds: 153.0,
            max_mireds: 500.0,
            legacy_supports_brightness: true,
            legacy_supports_color_temperature: true,
            legacy_supports_rgb: false,
            disabled_by_default: false,
        };
        assert_eq!(LightInfo::decode(&light.encode()).unwrap(), light);

        let switch = SwitchInfo {
            base: base.clone(),
            assumed_state: true,
            disabled_by_default: false,
        };
        assert_eq!(SwitchInfo::decode(&switch.encode()).unwrap(), switch);

        let sensor = SensorInfo {
            base: base.clone(),
            unit_of_measurement: "°C".to_string(),
            accuracy_decimals: 1,
            device_class: "temperature".to_string(),
            disabled_by_default: false,
        };
        assert_eq!(SensorInfo::decode(&sensor.encode()).unwrap(), sensor);

        let binary = BinarySensorInfo {
            base: base.clone(),
            device_class: "motion".to_string(),
            is_status_binary_sensor: false,
            disabled_by_default: false,
        };
        assert_eq!(BinarySensorInfo::decode(&binary.encode()).unwrap(), binary);

        let cover = CoverInfo {
            base: base.clone(),
            assumed_state: false,
            supports_position: true,
            supports_tilt: true,
            device_class: "garage".to_string(),
            supports_stop: true,
            disabled_by_default: false,
        };
        assert_eq!(CoverInfo::decode(&cover.encode()).unwrap(), cover);

        let climate = ClimateInfo {
            base: base.clone(),
            supported_modes: vec![climate_mode::OFF, climate_mode::HEAT, climate_mode::AUTO],
            supports_current_temperature: true,
            supports_action: true,
            disabled_by_default: false,
        };
        assert_eq!(ClimateInfo::decode(&climate.encode()).unwrap(), climate);

        let button = ButtonInfo {
            base,
            device_class: "restart".to_string(),
            disabled_by_default: false,
        };
        assert_eq!(ButtonInfo::decode(&button.encode()).unwrap(), button);
    }

    #[test]
    fn state_and_command_roundtrips() {
        let sensor = SensorStateUpdate {
            key: 11,
            state: 23.75,
            missing_state: false,
        };
        assert_eq!(SensorStateUpdate::decode(&sensor.encode()).unwrap(), sensor);

        let binary = BinarySensorStateUpdate {
            key: 12,
            state: true,
            missing_state: false,
        };
        assert_eq!(
            BinarySensorStateUpdate::decode(&binary.encode()).unwrap(),
            binary
        );

        let switch = SwitchStateUpdate {
            key: 13,
            state: true,
            missing_state: false,
        };
        assert_eq!(SwitchStateUpdate::decode(&switch.encode()).unwrap(), switch);

        let light = LightStateUpdate {
            key: 14,
            state: true,
            brightness: 0.42,
            color_temperature: 250.0,
            color_mode: color_mode::COLOR_TEMPERATURE,
            missing_state: false,
            ..LightStateUpdate::default()
        };
        assert_eq!(LightStateUpdate::decode(&light.encode()).unwrap(), light);

        let cover = CoverStateUpdate {
            key: 15,
            legacy_state: Some(legacy_cover_state::OPEN),
            position: Some(1.0),
            tilt: Some(0.25),
            current_operation: Some(cover_operation::OPENING),
        };
        assert_eq!(CoverStateUpdate::decode(&cover.encode()).unwrap(), cover);
        // An explicitly encoded default is still an explicit value.
        let encoded_default = CoverStateUpdate {
            key: 15,
            position: Some(0.0),
            current_operation: Some(cover_operation::IDLE),
            ..CoverStateUpdate::default()
        };
        assert_eq!(
            CoverStateUpdate::decode(&encoded_default.encode()).unwrap(),
            encoded_default
        );

        let climate = ClimateStateUpdate {
            key: 16,
            mode: Some(climate_mode::HEAT),
            current_temperature: Some(19.5),
            target_temperature: Some(21.0),
            action: Some(climate_action::HEATING),
            missing_state: false,
        };
        assert_eq!(
            ClimateStateUpdate::decode(&climate.encode()).unwrap(),
            climate
        );

        let switch_cmd = SwitchCommand {
            key: 21,
            state: true,
        };
        assert_eq!(
            SwitchCommand::decode(&switch_cmd.encode()).unwrap(),
            switch_cmd
        );

        let light_cmd = LightCommand {
            key: 22,
            state: Some(true),
            brightness: Some(0.5),
            color_temperature_mireds: Some(250.0),
            transition_length_ms: Some(500),
            ..LightCommand::default()
        };
        assert_eq!(
            LightCommand::decode(&light_cmd.encode()).unwrap(),
            light_cmd
        );

        let cover_cmd = CoverCommand {
            key: 23,
            position: Some(0.75),
            tilt: None,
            stop: false,
        };
        assert_eq!(
            CoverCommand::decode(&cover_cmd.encode()).unwrap(),
            cover_cmd
        );

        let climate_cmd = ClimateCommand {
            key: 24,
            mode: Some(climate_mode::COOL),
            target_temperature: Some(24.0),
        };
        assert_eq!(
            ClimateCommand::decode(&climate_cmd.encode()).unwrap(),
            climate_cmd
        );

        let button_cmd = ButtonCommand { key: 25 };
        assert_eq!(
            ButtonCommand::decode(&button_cmd.encode()).unwrap(),
            button_cmd
        );
    }

    #[test]
    fn light_color_and_color_temperature_roundtrip() {
        let info = LightInfo {
            base: EntityBase {
                key: 77,
                object_id: "strip".to_string(),
                name: "Strip".to_string(),
            },
            supported_color_modes: vec![color_mode::RGB_COLOR_TEMPERATURE, color_mode::RGB],
            min_mireds: 153.0,
            max_mireds: 500.0,
            legacy_supports_brightness: true,
            legacy_supports_color_temperature: false,
            legacy_supports_rgb: true,
            disabled_by_default: false,
        };
        let decoded = LightInfo::decode(&info.encode()).unwrap();
        assert_eq!(decoded, info);
        assert!(decoded.supports_rgb());
        assert!(decoded.supports_color_temperature());

        let ct_only = LightInfo {
            supported_color_modes: vec![color_mode::COLOR_TEMPERATURE],
            legacy_supports_rgb: false,
            ..info.clone()
        };
        assert!(!ct_only.supports_rgb());
        assert!(ct_only.supports_color_temperature());
        assert!(color_mode::has_rgb(color_mode::RGB_WHITE));
        assert!(color_mode::has_rgb(color_mode::RGB_COLD_WARM_WHITE));
        assert!(!color_mode::has_rgb(color_mode::COLOR_TEMPERATURE));
        assert!(color_mode::has_color_temperature(
            color_mode::RGB_COLOR_TEMPERATURE
        ));
        assert!(!color_mode::has_color_temperature(color_mode::RGB));
        assert!(!color_mode::has_color_temperature(color_mode::BRIGHTNESS));

        let state = LightStateUpdate {
            key: 77,
            state: true,
            brightness: 0.8,
            color_temperature: 300.0,
            color_mode: color_mode::RGB,
            color_brightness: 1.0,
            red: 1.0,
            green: 0.5,
            blue: 0.25,
            missing_state: false,
        };
        let frame = state.encode();
        assert_eq!(LightStateUpdate::decode(&frame).unwrap(), state);
        for cut in 0..frame.len() {
            let _ = LightStateUpdate::decode(&frame[..cut]);
        }
        assert!(LightStateUpdate::decode(&frame[..frame.len() - 1]).is_err());

        let command = LightCommand {
            key: 77,
            state: Some(true),
            brightness: None,
            color_temperature_mireds: None,
            transition_length_ms: None,
            rgb: Some([0.0, 0.5, 1.0]),
            color_brightness: Some(1.0),
            color_mode: Some(color_mode::RGB),
        };
        let frame = command.encode();
        assert_eq!(LightCommand::decode(&frame).unwrap(), command);
        for cut in 0..frame.len() {
            let _ = LightCommand::decode(&frame[..cut]);
        }
        assert!(LightCommand::decode(&frame[..frame.len() - 1]).is_err());

        // Without has_rgb the channel values are ignored, as the protocol says.
        let mut stray = Vec::new();
        encode_fixed32_field(1, 77, &mut stray);
        encode_float_field(7, 1.0, &mut stray);
        assert_eq!(LightCommand::decode(&stray).unwrap().rgb, None);

        let ct = LightCommand {
            key: 77,
            color_temperature_mireds: Some(370.0),
            ..LightCommand::default()
        };
        assert_eq!(LightCommand::decode(&ct.encode()).unwrap(), ct);
    }

    /// proto3 drops zero-valued scalars, so key-only cover/climate frames are the
    /// wire form of "fully closed and idle" / "off". They must decode with the
    /// proto3 defaults instead of looking empty.
    #[test]
    fn key_only_state_frames_decode_with_proto3_defaults() {
        let cover = CoverStateUpdate::decode(&[0x0d, 0x07, 0x00, 0x00, 0x00]).unwrap();
        assert_eq!(cover.key, 7);
        assert_eq!(cover.position, Some(0.0));
        assert_eq!(cover.current_operation, Some(cover_operation::IDLE));
        assert_eq!(cover.legacy_state, None);
        assert_eq!(cover.tilt, None);

        let climate = ClimateStateUpdate::decode(&[0x0d, 0x06, 0x00, 0x00, 0x00]).unwrap();
        assert_eq!(climate.key, 6);
        assert_eq!(climate.mode, Some(climate_mode::OFF));
        assert_eq!(climate.action, Some(climate_action::OFF));
        // Missing measurements stay absent; they are never fabricated as 0.0.
        assert_eq!(climate.current_temperature, None);
        assert_eq!(climate.target_temperature, None);
    }

    #[test]
    fn climate_mode_and_action_strings_are_stable() {
        assert_eq!(climate_mode::as_str(climate_mode::HEAT_COOL), "heat_cool");
        assert_eq!(climate_mode::parse("HEAT"), Some(climate_mode::HEAT));
        for mode in [1, 6] {
            assert_eq!(climate_mode::parse(climate_mode::as_str(mode)), Some(mode));
        }
        assert_eq!(climate_mode::parse("not-a-mode"), None);
        assert_eq!(climate_action::as_str(climate_action::HEATING), "heating");
        assert_eq!(cover_operation::as_str(cover_operation::CLOSING), "closing");
    }

    #[test]
    fn handshake_message_roundtrips() {
        let hello = HelloRequest {
            client_info: "wrath".to_string(),
            api_version_major: 1,
            api_version_minor: 10,
        };
        let encoded = hello.encode();
        let mut decoder = Decoder::new(&encoded);
        let mut client_info = String::new();
        let mut major = 0;
        let mut minor = 0;
        while let Some(field) = decoder.next_field().unwrap() {
            match field.number {
                1 => client_info = field.as_str_lossy(),
                2 => major = field.as_u32(),
                3 => minor = field.as_u32(),
                _ => {}
            }
        }
        assert_eq!(client_info, "wrath");
        assert_eq!((major, minor), (1, 10));

        let response = HelloResponse {
            api_version_major: 1,
            api_version_minor: 10,
            server_info: "2026.11.0".to_string(),
            name: "attic-node".to_string(),
        };
        let mut buf = Vec::new();
        encode_uint32_field(1, response.api_version_major, &mut buf);
        encode_uint32_field(2, response.api_version_minor, &mut buf);
        encode_string_field(3, &response.server_info, &mut buf);
        encode_string_field(4, &response.name, &mut buf);
        assert_eq!(HelloResponse::decode(&buf).unwrap(), response);

        assert!(ConnectRequest.encode().is_empty());
        let connect = ConnectResponse {
            invalid_password: true,
        };
        let mut buf = Vec::new();
        encode_bool_field(1, true, &mut buf);
        assert_eq!(ConnectResponse::decode(&buf).unwrap(), connect);
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        // Deterministic pseudo-random payloads exercise every decoder path.
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..256 {
            let mut payload = Vec::new();
            for _ in 0..48 {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                payload.push((seed >> 33) as u8);
            }
            let _ = HelloResponse::decode(&payload);
            let _ = DeviceInfo::decode(&payload);
            let _ = LightInfo::decode(&payload);
            let _ = SwitchInfo::decode(&payload);
            let _ = SensorInfo::decode(&payload);
            let _ = BinarySensorInfo::decode(&payload);
            let _ = CoverInfo::decode(&payload);
            let _ = ClimateInfo::decode(&payload);
            let _ = ButtonInfo::decode(&payload);
            let _ = SensorStateUpdate::decode(&payload);
            let _ = BinarySensorStateUpdate::decode(&payload);
            let _ = SwitchStateUpdate::decode(&payload);
            let _ = LightStateUpdate::decode(&payload);
            let _ = CoverStateUpdate::decode(&payload);
            let _ = ClimateStateUpdate::decode(&payload);
            let _ = SwitchCommand::decode(&payload);
            let _ = LightCommand::decode(&payload);
            let _ = CoverCommand::decode(&payload);
            let _ = ClimateCommand::decode(&payload);
            let _ = ButtonCommand::decode(&payload);
        }
    }
}
