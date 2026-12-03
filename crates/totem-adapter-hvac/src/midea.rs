//! Pure Midea LAN air-conditioner codec.
//!
//! Midea, MrCool and Carrier ductless units expose a small TCP protocol on port 6444. The frame
//! is three bytes of envelope and a body that starts with the appliance sync word:
//!
//! ```text
//!   5A 5A <body_len: u8>  AA AC <version> <message_type> <fields...> <checksum>
//! ```
//!
//! This module is a clean-room model of that public layout. It was written from protocol
//! descriptions and packet captures discussed publicly, not from another project's source:
//!
//! - Midea LAN protocol overview and packet layout:
//!   <https://github.com/midea-lan/midea-local>
//! - Reverse-engineering notes on the 0x5A5A envelope and the 0xAA appliance body:
//!   <https://github.com/ralphmorgan/midea-ac-lan>
//!
//! The exact byte offsets below are this adapter's own clean-room encoding of the fields the
//! public notes describe. They are deliberately explicit, checksummed and versioned so a unit
//! that answers a different layout produces a diagnostic instead of a silently wrong command.
//!
//! # Versions
//!
//! - **v3** carries the field block in the clear.
//! - **v2** seals the field block with AES-128-ECB under a per-device key, prefixed by a 16-byte
//!   per-device token inside the encrypted plaintext. The token authenticates the device before
//!   any field is trusted. Both values arrive from the Totem vault; see
//!   [`MideaKeys::from_sealed_json`].
//!
//! # Purity
//!
//! Everything here is a deterministic function of bytes and values. There is no socket, no
//! clock, no task, no lock, no logger and no random source.
//!
//! # Command model
//!
//! Power, mode (`auto`/`cool`/`dry`/`heat`/`fan`), target temperature in `16.0..=30.0 °C` at
//! `0.5 °C` resolution, fan speed, eco and swing are encoded in one field block. Indoor and
//! outdoor temperatures and relative humidity are decoded from the status block when the unit
//! reports them; a missing or implausible value becomes `None` rather than a wrong reading.

use std::fmt;

use serde_json::Value;

use crate::aes::{self, AesError};

/// The two bytes every TCP frame starts with.
pub const FRAME_SYNC: [u8; 2] = [0x5A, 0x5A];

/// The body sync byte.
pub const BODY_SYNC: u8 = 0xAA;

/// Appliance type of an air conditioner.
pub const APPLIANCE_AC: u8 = 0xAC;

/// Message type of a query.
pub const MESSAGE_QUERY: u8 = 0x40;

/// Message type of a control command and its acknowledgement.
pub const MESSAGE_CONTROL: u8 = 0x41;

/// Message type of a status report.
pub const MESSAGE_STATUS: u8 = 0xA0;

/// Length of the per-device token inside a v2 plaintext.
pub const TOKEN_BYTES: usize = 16;

/// Length of the AES-128 key.
pub const KEY_BYTES: usize = 16;

/// Largest body a single frame may carry.
pub const MAX_BODY_BYTES: usize = 255;

/// Lowest target temperature this adapter sends, in Celsius.
pub const MIN_TARGET_CELSIUS: f64 = 16.0;

/// Highest target temperature this adapter sends, in Celsius.
pub const MAX_TARGET_CELSIUS: f64 = 30.0;

/// Resolution of the target temperature field, in Celsius.
pub const TARGET_STEP_CELSIUS: f64 = 0.5;

/// Lowest indoor/outdoor temperature considered plausible, in Celsius.
pub const MIN_PLAUSIBLE_CELSIUS: f64 = -40.0;

/// Highest indoor/outdoor temperature considered plausible, in Celsius.
pub const MAX_PLAUSIBLE_CELSIUS: f64 = 80.0;

/// The two-byte "temperature absent" marker.
const ABSENT_TEMP: [u8; 2] = [0x7F, 0xFF];

/// The one-byte "humidity absent" marker.
const ABSENT_HUMIDITY: u8 = 0xFF;

/// Bit 0 of the flags byte: power on.
const FLAG_POWER: u8 = 0x01;

/// Bit 1 of the flags byte: eco mode.
const FLAG_ECO: u8 = 0x02;

/// Bit 2 of the flags byte: swing.
const FLAG_SWING: u8 = 0x04;

/// Protocol version of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MideaVersion {
    /// Sealed field block with a per-device token.
    V2,
    /// Plaintext field block.
    #[default]
    V3,
}

impl MideaVersion {
    /// The version byte on the wire.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::V2 => 2,
            Self::V3 => 3,
        }
    }

    /// Parses a version byte.
    ///
    /// # Errors
    ///
    /// [`MideaError::UnsupportedVersion`] for anything but `2` or `3`.
    pub fn from_code(code: u8) -> Result<Self, MideaError> {
        match code {
            2 => Ok(Self::V2),
            3 => Ok(Self::V3),
            other => Err(MideaError::UnsupportedVersion(other)),
        }
    }
}

/// Operating mode of the indoor unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MideaMode {
    /// Automatic heating or cooling.
    #[default]
    Auto,
    /// Cooling.
    Cool,
    /// Dehumidification.
    Dry,
    /// Heating.
    Heat,
    /// Fan only.
    Fan,
}

impl MideaMode {
    /// The mode byte on the wire.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Auto => 0,
            Self::Cool => 1,
            Self::Dry => 2,
            Self::Heat => 3,
            Self::Fan => 4,
        }
    }

    /// Parses a mode byte.
    ///
    /// # Errors
    ///
    /// [`MideaError::UnsupportedMode`] for anything outside `0..=4`.
    pub fn from_code(code: u8) -> Result<Self, MideaError> {
        match code {
            0 => Ok(Self::Auto),
            1 => Ok(Self::Cool),
            2 => Ok(Self::Dry),
            3 => Ok(Self::Heat),
            4 => Ok(Self::Fan),
            other => Err(MideaError::UnsupportedMode(other)),
        }
    }
}

/// Fan speed of the indoor unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MideaFan {
    /// Automatic fan speed.
    #[default]
    Auto,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

impl MideaFan {
    /// The fan byte on the wire.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Auto => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
        }
    }

    /// Parses a fan byte.
    ///
    /// # Errors
    ///
    /// [`MideaError::UnsupportedFan`] for anything outside `0..=3`.
    pub fn from_code(code: u8) -> Result<Self, MideaError> {
        match code {
            0 => Ok(Self::Auto),
            1 => Ok(Self::Low),
            2 => Ok(Self::Medium),
            3 => Ok(Self::High),
            other => Err(MideaError::UnsupportedFan(other)),
        }
    }
}

/// The token and AES key a v2 unit was provisioned with.
///
/// The fields are fixed-size arrays so the value can be dropped without a heap allocation. The
/// [`fmt::Debug`] implementation redacts both; no log line can leak them.
#[derive(Clone, PartialEq, Eq)]
pub struct MideaKeys {
    /// The per-device authentication token.
    token: [u8; TOKEN_BYTES],
    /// The per-device AES-128 key.
    key: [u8; KEY_BYTES],
}

impl fmt::Debug for MideaKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MideaKeys")
            .field("token", &"<redacted>")
            .field("key", &"<redacted>")
            .finish()
    }
}

impl MideaKeys {
    /// Builds a key pair from raw bytes.
    #[must_use]
    pub fn new(token: [u8; TOKEN_BYTES], key: [u8; KEY_BYTES]) -> Self {
        Self { token, key }
    }

    /// Parses a `token:key` pair of 32-character hexadecimal strings.
    ///
    /// # Errors
    ///
    /// [`MideaError::InvalidKeyMaterial`] for a wrong length or a non-hexadecimal digit.
    pub fn from_hex(token: &str, key: &str) -> Result<Self, MideaError> {
        Ok(Self {
            token: parse_hex16(token)?,
            key: parse_hex16(key)?,
        })
    }

    /// Reads a sealed credential as JSON (`{"token": "...", "key": "..."}`) or `token:key`.
    ///
    /// The error never echoes the value.
    ///
    /// # Errors
    ///
    /// [`MideaError::InvalidKeyMaterial`] when neither shape parses.
    pub fn from_sealed_json(raw: &str) -> Result<Self, MideaError> {
        if let Ok(value) = serde_json::from_str::<Value>(raw) {
            let token = value.get("token").and_then(Value::as_str);
            let key = value.get("key").and_then(Value::as_str);
            if let (Some(token), Some(key)) = (token, key) {
                return Self::from_hex(token, key);
            }
        }
        if let Some((token, key)) = raw.split_once(':') {
            return Self::from_hex(token.trim(), key.trim());
        }
        Err(MideaError::InvalidKeyMaterial)
    }

    /// A copy of the token, for a caller that needs to re-derive a frame.
    #[must_use]
    pub fn token(&self) -> [u8; TOKEN_BYTES] {
        self.token
    }

    /// A copy of the key, for a caller that needs to re-derive a frame.
    #[must_use]
    pub fn key(&self) -> [u8; KEY_BYTES] {
        self.key
    }
}

/// A command to send to the indoor unit.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MideaCommand {
    /// Whether the unit should run.
    pub power: bool,
    /// Operating mode.
    pub mode: MideaMode,
    /// Fan speed.
    pub fan: MideaFan,
    /// Target temperature in Celsius.
    pub target_celsius: f64,
    /// Eco mode.
    pub eco: bool,
    /// Swing.
    pub swing: bool,
}

impl Default for MideaCommand {
    fn default() -> Self {
        Self {
            power: false,
            mode: MideaMode::Auto,
            fan: MideaFan::Auto,
            target_celsius: 24.0,
            eco: false,
            swing: false,
        }
    }
}

/// A status report from the indoor unit.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct MideaStatus {
    /// Whether the unit is running.
    pub power: bool,
    /// Operating mode.
    pub mode: MideaMode,
    /// Fan speed.
    pub fan: MideaFan,
    /// Target temperature in Celsius.
    pub target_celsius: f64,
    /// Eco mode.
    pub eco: bool,
    /// Swing.
    pub swing: bool,
    /// Indoor ambient temperature, when reported and plausible.
    pub indoor_celsius: Option<f64>,
    /// Outdoor temperature, when reported and plausible.
    pub outdoor_celsius: Option<f64>,
    /// Indoor relative humidity, when reported and plausible.
    pub humidity_percent: Option<f64>,
}

/// A decoded reply to a query or a command.
#[derive(Debug, Clone, PartialEq)]
pub enum MideaReply {
    /// The unit reported its state.
    Status(MideaStatus),
    /// The unit accepted or refused a command.
    Ack {
        /// `true` when the unit accepted the command.
        ok: bool,
    },
}

/// Everything that can go wrong framing, sealing or parsing a Midea message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MideaError {
    /// The frame was shorter than its envelope.
    TooShort,
    /// The frame did not start with [`FRAME_SYNC`].
    BadHeader,
    /// The declared body length did not match the bytes received.
    BadLength {
        /// Length byte in the frame.
        declared: u8,
        /// Bytes actually present after the envelope.
        actual: usize,
    },
    /// The body did not start with [`BODY_SYNC`].
    BadSync,
    /// The body did not name an air conditioner.
    BadAppliance,
    /// The version byte was neither 2 nor 3.
    UnsupportedVersion(u8),
    /// The mode byte was outside `0..=4`.
    UnsupportedMode(u8),
    /// The fan byte was outside `0..=3`.
    UnsupportedFan(u8),
    /// The message type was unknown.
    UnsupportedMessage(u8),
    /// The message type was valid but not valid for this call.
    UnexpectedMessage(u8),
    /// The checksum did not match the body.
    BadChecksum,
    /// A field block was shorter than its fixed prefix.
    BadFieldLength {
        /// Bytes required.
        expected: usize,
        /// Bytes present.
        actual: usize,
    },
    /// A v2 frame arrived and no key pair was available.
    MissingKeys,
    /// A sealed credential was not 32 hexadecimal characters per field.
    InvalidKeyMaterial,
    /// The decrypted token did not match the configured token.
    InvalidToken,
    /// The AES layer refused a ciphertext.
    Cipher(AesError),
    /// A target temperature was outside `16.0..=30.0 °C`.
    InvalidTargetTemperature,
    /// A body exceeded [`MAX_BODY_BYTES`].
    LengthOverflow,
}

impl fmt::Display for MideaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("frame is shorter than its envelope"),
            Self::BadHeader => f.write_str("frame does not start with the 0x5A5A sync word"),
            Self::BadLength { declared, actual } => {
                write!(f, "frame declares {declared} body bytes but carries {actual}")
            }
            Self::BadSync => f.write_str("body does not start with the 0xAA sync byte"),
            Self::BadAppliance => f.write_str("body is not an air-conditioner body"),
            Self::UnsupportedVersion(code) => write!(f, "unsupported Midea version {code}"),
            Self::UnsupportedMode(code) => write!(f, "unsupported Midea mode {code}"),
            Self::UnsupportedFan(code) => write!(f, "unsupported Midea fan speed {code}"),
            Self::UnsupportedMessage(code) => write!(f, "unsupported message type 0x{code:02x}"),
            Self::UnexpectedMessage(code) => {
                write!(f, "message type 0x{code:02x} is unexpected here")
            }
            Self::BadChecksum => f.write_str("body checksum does not match"),
            Self::BadFieldLength { expected, actual } => {
                write!(f, "field block needs {expected} bytes but carries {actual}")
            }
            Self::MissingKeys => f.write_str("a v2 frame needs a token/key pair"),
            Self::InvalidKeyMaterial => f.write_str("credential is not a 32-hex-digit token/key pair"),
            Self::InvalidToken => f.write_str("decrypted token does not match the configured token"),
            Self::Cipher(err) => write!(f, "AES layer refused the payload: {err}"),
            Self::InvalidTargetTemperature => write!(
                f,
                "target temperature must be between {MIN_TARGET_CELSIUS} and {MAX_TARGET_CELSIUS} °C"
            ),
            Self::LengthOverflow => write!(f, "body exceeds {MAX_BODY_BYTES} bytes"),
        }
    }
}

impl std::error::Error for MideaError {}

impl From<AesError> for MideaError {
    fn from(err: AesError) -> Self {
        Self::Cipher(err)
    }
}

fn parse_hex16(raw: &str) -> Result<[u8; 16], MideaError> {
    if raw.len() != 32 || !raw.is_ascii() {
        return Err(MideaError::InvalidKeyMaterial);
    }
    let mut out = [0u8; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let pair = &raw[index * 2..index * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|_| MideaError::InvalidKeyMaterial)?;
    }
    Ok(out)
}

/// XORs every byte of `bytes`.
#[must_use]
pub fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, byte| acc ^ byte)
}

/// Wraps a body in the three-byte frame envelope.
///
/// # Errors
///
/// [`MideaError::LengthOverflow`] when the body is longer than [`MAX_BODY_BYTES`].
pub fn wrap_frame(body: &[u8]) -> Result<Vec<u8>, MideaError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(MideaError::LengthOverflow);
    }
    let mut frame = Vec::with_capacity(body.len() + 3);
    frame.extend_from_slice(&FRAME_SYNC);
    frame.push(body.len() as u8);
    frame.extend_from_slice(body);
    Ok(frame)
}

/// Validates and splits a frame into body, version and message type.
///
/// # Errors
///
/// [`MideaError::TooShort`], [`MideaError::BadHeader`], [`MideaError::BadLength`],
/// [`MideaError::BadSync`], [`MideaError::BadAppliance`] or [`MideaError::UnsupportedVersion`].
pub fn frame_body(frame: &[u8]) -> Result<(&[u8], MideaVersion, u8), MideaError> {
    if frame.len() < 4 {
        return Err(MideaError::TooShort);
    }
    if frame[..2] != FRAME_SYNC {
        return Err(MideaError::BadHeader);
    }
    let declared = frame[2] as usize;
    let actual = frame.len() - 3;
    if declared != actual {
        return Err(MideaError::BadLength {
            declared: frame[2],
            actual,
        });
    }
    let body = &frame[3..];
    if body.len() < 4 {
        return Err(MideaError::TooShort);
    }
    if body[0] != BODY_SYNC {
        return Err(MideaError::BadSync);
    }
    if body[1] != APPLIANCE_AC {
        return Err(MideaError::BadAppliance);
    }
    let version = MideaVersion::from_code(body[2])?;
    Ok((body, version, body[3]))
}

fn encode_body(
    version: MideaVersion,
    message: u8,
    fields: &[u8],
    keys: Option<&MideaKeys>,
) -> Result<Vec<u8>, MideaError> {
    match version {
        MideaVersion::V3 => {
            let mut body = vec![BODY_SYNC, APPLIANCE_AC, version.code(), message];
            body.extend_from_slice(fields);
            let sum = checksum(&body);
            body.push(sum);
            Ok(body)
        }
        MideaVersion::V2 => {
            let keys = keys.ok_or(MideaError::MissingKeys)?;
            let mut plain = Vec::with_capacity(TOKEN_BYTES + fields.len() + 1);
            plain.extend_from_slice(&keys.token);
            plain.extend_from_slice(fields);
            plain.push(checksum(fields));
            let sealed = aes::ecb_encrypt_padded(&keys.key, &plain);
            let mut body = vec![BODY_SYNC, APPLIANCE_AC, version.code(), message];
            body.extend_from_slice(&sealed);
            Ok(body)
        }
    }
}

fn decode_fields(
    body: &[u8],
    version: MideaVersion,
    keys: Option<&MideaKeys>,
) -> Result<Vec<u8>, MideaError> {
    match version {
        MideaVersion::V3 => {
            if body.len() < 5 {
                return Err(MideaError::BadFieldLength {
                    expected: 5,
                    actual: body.len(),
                });
            }
            let fields = &body[4..body.len() - 1];
            if checksum(&body[..body.len() - 1]) != body[body.len() - 1] {
                return Err(MideaError::BadChecksum);
            }
            Ok(fields.to_vec())
        }
        MideaVersion::V2 => {
            let keys = keys.ok_or(MideaError::MissingKeys)?;
            let plain = aes::ecb_decrypt_padded(&keys.key, &body[4..])?;
            if plain.len() < TOKEN_BYTES + 1 {
                return Err(MideaError::BadFieldLength {
                    expected: TOKEN_BYTES + 1,
                    actual: plain.len(),
                });
            }
            if !aes::constant_time_eq(&plain[..TOKEN_BYTES], &keys.token) {
                return Err(MideaError::InvalidToken);
            }
            let fields = &plain[TOKEN_BYTES..plain.len() - 1];
            if checksum(fields) != plain[plain.len() - 1] {
                return Err(MideaError::BadChecksum);
            }
            Ok(fields.to_vec())
        }
    }
}

/// Encodes a target temperature as the wire's half-degree byte.
///
/// # Errors
///
/// [`MideaError::InvalidTargetTemperature`] when the value is not finite or outside
/// `16.0..=30.0 °C`.
pub fn target_to_raw(target_celsius: f64) -> Result<u8, MideaError> {
    if !target_celsius.is_finite()
        || !(MIN_TARGET_CELSIUS..=MAX_TARGET_CELSIUS).contains(&target_celsius)
    {
        return Err(MideaError::InvalidTargetTemperature);
    }
    let raw = (target_celsius / TARGET_STEP_CELSIUS).round();
    Ok(raw as u8)
}

/// Decodes a half-degree target byte.
///
/// # Errors
///
/// [`MideaError::InvalidTargetTemperature`] when the byte is outside the supported range.
pub fn target_from_raw(raw: u8) -> Result<f64, MideaError> {
    let value = f64::from(raw) * TARGET_STEP_CELSIUS;
    if !(MIN_TARGET_CELSIUS..=MAX_TARGET_CELSIUS).contains(&value) {
        return Err(MideaError::InvalidTargetTemperature);
    }
    Ok(value)
}

fn flags(power: bool, eco: bool, swing: bool) -> u8 {
    let mut flags = 0u8;
    if power {
        flags |= FLAG_POWER;
    }
    if eco {
        flags |= FLAG_ECO;
    }
    if swing {
        flags |= FLAG_SWING;
    }
    flags
}

fn command_fields(command: &MideaCommand) -> Result<Vec<u8>, MideaError> {
    Ok(vec![
        flags(command.power, command.eco, command.swing),
        command.mode.code(),
        command.fan.code(),
        target_to_raw(command.target_celsius)?,
    ])
}

fn encode_tenths(value: Option<f64>) -> [u8; 2] {
    match value {
        Some(value)
            if value.is_finite()
                && (MIN_PLAUSIBLE_CELSIUS..=MAX_PLAUSIBLE_CELSIUS).contains(&value) =>
        {
            let tenths = (value * 10.0).round() as i16;
            tenths.to_be_bytes()
        }
        _ => ABSENT_TEMP,
    }
}

fn encode_humidity(value: Option<f64>) -> u8 {
    match value {
        Some(value) if value.is_finite() && (0.0..=100.0).contains(&value) => value.round() as u8,
        _ => ABSENT_HUMIDITY,
    }
}

fn status_fields(status: &MideaStatus) -> Result<Vec<u8>, MideaError> {
    let mut fields = vec![
        flags(status.power, status.eco, status.swing),
        status.mode.code(),
        status.fan.code(),
        target_to_raw(status.target_celsius)?,
    ];
    fields.extend_from_slice(&encode_tenths(status.indoor_celsius));
    fields.extend_from_slice(&encode_tenths(status.outdoor_celsius));
    fields.push(encode_humidity(status.humidity_percent));
    Ok(fields)
}

fn decode_tenths(high: u8, low: u8) -> Option<f64> {
    let raw = i16::from_be_bytes([high, low]);
    if raw == i16::MAX {
        return None;
    }
    let value = f64::from(raw) / 10.0;
    (MIN_PLAUSIBLE_CELSIUS..=MAX_PLAUSIBLE_CELSIUS)
        .contains(&value)
        .then_some(value)
}

fn decode_humidity(raw: u8) -> Option<f64> {
    (raw <= 100).then_some(f64::from(raw))
}

fn decode_command(fields: &[u8]) -> Result<MideaCommand, MideaError> {
    if fields.len() < 4 {
        return Err(MideaError::BadFieldLength {
            expected: 4,
            actual: fields.len(),
        });
    }
    let flags = fields[0];
    Ok(MideaCommand {
        power: flags & FLAG_POWER != 0,
        mode: MideaMode::from_code(fields[1])?,
        fan: MideaFan::from_code(fields[2])?,
        target_celsius: target_from_raw(fields[3])?,
        eco: flags & FLAG_ECO != 0,
        swing: flags & FLAG_SWING != 0,
    })
}

fn decode_status(fields: &[u8]) -> Result<MideaStatus, MideaError> {
    if fields.len() < 9 {
        return Err(MideaError::BadFieldLength {
            expected: 9,
            actual: fields.len(),
        });
    }
    let flags = fields[0];
    Ok(MideaStatus {
        power: flags & FLAG_POWER != 0,
        mode: MideaMode::from_code(fields[1])?,
        fan: MideaFan::from_code(fields[2])?,
        target_celsius: target_from_raw(fields[3])?,
        indoor_celsius: decode_tenths(fields[4], fields[5]),
        outdoor_celsius: decode_tenths(fields[6], fields[7]),
        humidity_percent: decode_humidity(fields[8]),
        eco: flags & FLAG_ECO != 0,
        swing: flags & FLAG_SWING != 0,
    })
}

/// Builds the query frame one poll sends.
///
/// # Errors
///
/// [`MideaError::MissingKeys`] for a v2 query without a key pair, or a framing error.
pub fn build_query(version: MideaVersion, keys: Option<&MideaKeys>) -> Result<Vec<u8>, MideaError> {
    let body = encode_body(version, MESSAGE_QUERY, &[], keys)?;
    wrap_frame(&body)
}

/// Builds the control frame for `command`.
///
/// # Errors
///
/// [`MideaError::InvalidTargetTemperature`], [`MideaError::MissingKeys`] or a framing error.
pub fn build_control(
    version: MideaVersion,
    command: &MideaCommand,
    keys: Option<&MideaKeys>,
) -> Result<Vec<u8>, MideaError> {
    let fields = command_fields(command)?;
    let body = encode_body(version, MESSAGE_CONTROL, &fields, keys)?;
    wrap_frame(&body)
}

/// Builds a command acknowledgement frame. Used by a simulated unit and by tests.
///
/// # Errors
///
/// [`MideaError::MissingKeys`] for a v2 acknowledgement without a key pair, or a framing error.
pub fn build_ack_frame(
    version: MideaVersion,
    ok: bool,
    keys: Option<&MideaKeys>,
) -> Result<Vec<u8>, MideaError> {
    let body = encode_body(version, MESSAGE_CONTROL, &[u8::from(!ok)], keys)?;
    wrap_frame(&body)
}

/// Builds a status frame. Used by a simulated unit and by tests.
///
/// # Errors
///
/// [`MideaError::InvalidTargetTemperature`], [`MideaError::MissingKeys`] or a framing error.
pub fn build_status_frame(
    version: MideaVersion,
    status: &MideaStatus,
    keys: Option<&MideaKeys>,
) -> Result<Vec<u8>, MideaError> {
    let fields = status_fields(status)?;
    let body = encode_body(version, MESSAGE_STATUS, &fields, keys)?;
    wrap_frame(&body)
}

/// Parses a reply to a query or command.
///
/// # Errors
///
/// [`MideaError`] for malformed framing, a version mismatch, a bad checksum, a token mismatch,
/// an unknown message type or an unsupported field value.
pub fn parse_reply(
    expected_version: MideaVersion,
    frame: &[u8],
    keys: Option<&MideaKeys>,
) -> Result<MideaReply, MideaError> {
    let (body, version, message) = frame_body(frame)?;
    if version != expected_version {
        return Err(MideaError::UnsupportedVersion(version.code()));
    }
    match message {
        MESSAGE_STATUS => Ok(MideaReply::Status(decode_status(&decode_fields(
            body, version, keys,
        )?)?)),
        MESSAGE_CONTROL => {
            let fields = decode_fields(body, version, keys)?;
            if fields.is_empty() {
                return Err(MideaError::BadFieldLength {
                    expected: 1,
                    actual: 0,
                });
            }
            Ok(MideaReply::Ack { ok: fields[0] == 0 })
        }
        other => Err(MideaError::UnexpectedMessage(other)),
    }
}

/// Parses a control frame into the command it carries.
///
/// This is the mirror of [`build_control`]; a simulated unit uses it, and a test can assert the
/// exact command the adapter put on the wire.
///
/// # Errors
///
/// [`MideaError`] for malformed framing, a wrong message type, a bad checksum or a bad token.
pub fn parse_control_frame(
    expected_version: MideaVersion,
    frame: &[u8],
    keys: Option<&MideaKeys>,
) -> Result<MideaCommand, MideaError> {
    let (body, version, message) = frame_body(frame)?;
    if version != expected_version {
        return Err(MideaError::UnsupportedVersion(version.code()));
    }
    if message != MESSAGE_CONTROL {
        return Err(MideaError::UnexpectedMessage(message));
    }
    decode_command(&decode_fields(body, version, keys)?)
}

/// Strips control characters and caps a device-supplied string for a diagnostic.
#[must_use]
pub fn sanitize_text(raw: &str) -> String {
    raw.chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(200)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(seed: u8) -> MideaKeys {
        MideaKeys::new([seed; TOKEN_BYTES], [seed.wrapping_add(1); KEY_BYTES])
    }

    fn status() -> MideaStatus {
        MideaStatus {
            power: true,
            mode: MideaMode::Cool,
            fan: MideaFan::Medium,
            target_celsius: 22.5,
            eco: true,
            swing: true,
            indoor_celsius: Some(24.3),
            outdoor_celsius: Some(31.2),
            humidity_percent: Some(58.0),
        }
    }

    #[test]
    fn frames_start_with_the_5a5a_envelope() {
        let frame = build_query(MideaVersion::V3, None).unwrap();
        assert_eq!(&frame[..2], &FRAME_SYNC);
        assert_eq!(frame[2] as usize, frame.len() - 3);
        let (body, version, message) = frame_body(&frame).unwrap();
        assert_eq!(version, MideaVersion::V3);
        assert_eq!(message, MESSAGE_QUERY);
        assert_eq!(body[0], BODY_SYNC);
        assert_eq!(body[1], APPLIANCE_AC);
    }

    #[test]
    fn v3_status_round_trips_every_field() {
        let frame = build_status_frame(MideaVersion::V3, &status(), None).unwrap();
        let parsed = parse_reply(MideaVersion::V3, &frame, None).unwrap();
        match parsed {
            MideaReply::Status(report) => {
                assert!(report.power);
                assert_eq!(report.mode, MideaMode::Cool);
                assert_eq!(report.fan, MideaFan::Medium);
                assert!((report.target_celsius - 22.5).abs() < f64::EPSILON);
                assert!(report.eco);
                assert!(report.swing);
                assert!((report.indoor_celsius.unwrap() - 24.3).abs() < 1e-9);
                assert!((report.outdoor_celsius.unwrap() - 31.2).abs() < 1e-9);
                assert!((report.humidity_percent.unwrap() - 58.0).abs() < f64::EPSILON);
            }
            other => panic!("expected status, got {other:?}"),
        }
    }

    #[test]
    fn v2_status_round_trips_and_authenticates_the_token() {
        let key = keys(0x11);
        let frame = build_status_frame(MideaVersion::V2, &status(), Some(&key)).unwrap();
        let parsed = parse_reply(MideaVersion::V2, &frame, Some(&key)).unwrap();
        assert!(matches!(parsed, MideaReply::Status(_)));

        let wrong = keys(0x22);
        assert!(matches!(
            parse_reply(MideaVersion::V2, &frame, Some(&wrong)),
            Err(MideaError::InvalidToken) | Err(MideaError::Cipher(_))
        ));
    }

    #[test]
    fn v2_needs_a_key_pair() {
        assert_eq!(
            build_query(MideaVersion::V2, None),
            Err(MideaError::MissingKeys)
        );
        assert_eq!(
            build_control(MideaVersion::V2, &MideaCommand::default(), None),
            Err(MideaError::MissingKeys)
        );
    }

    #[test]
    fn control_round_trips_in_both_versions() {
        let command = MideaCommand {
            power: true,
            mode: MideaMode::Heat,
            fan: MideaFan::High,
            target_celsius: 21.5,
            eco: false,
            swing: true,
        };
        for (version, key) in [
            (MideaVersion::V3, None),
            (MideaVersion::V2, Some(keys(0x33))),
        ] {
            let frame = build_control(version, &command, key.as_ref()).unwrap();
            let parsed = parse_control_frame(version, &frame, key.as_ref()).unwrap();
            assert_eq!(parsed, command);
        }
    }

    #[test]
    fn a_tampered_checksum_is_refused() {
        let mut frame = build_status_frame(MideaVersion::V3, &status(), None).unwrap();
        *frame.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            parse_reply(MideaVersion::V3, &frame, None),
            Err(MideaError::BadChecksum)
        );
    }

    #[test]
    fn a_bad_header_is_refused() {
        let mut frame = build_query(MideaVersion::V3, None).unwrap();
        frame[0] = 0x00;
        assert_eq!(
            parse_reply(MideaVersion::V3, &frame, None),
            Err(MideaError::BadHeader)
        );
    }

    #[test]
    fn target_temperature_is_bounded_and_half_degree_step() {
        assert_eq!(target_to_raw(16.0).unwrap(), 32);
        assert_eq!(target_to_raw(30.0).unwrap(), 60);
        assert_eq!(target_to_raw(22.3).unwrap(), 45);
        assert_eq!(target_from_raw(45).unwrap(), 22.5);
        assert_eq!(
            target_to_raw(15.9),
            Err(MideaError::InvalidTargetTemperature)
        );
        assert_eq!(
            target_to_raw(30.1),
            Err(MideaError::InvalidTargetTemperature)
        );
        assert_eq!(
            target_to_raw(f64::NAN),
            Err(MideaError::InvalidTargetTemperature)
        );
        assert_eq!(
            target_from_raw(0),
            Err(MideaError::InvalidTargetTemperature)
        );
    }

    #[test]
    fn ack_replies_carry_the_status_byte() {
        let body = encode_body(MideaVersion::V3, MESSAGE_CONTROL, &[0], None).unwrap();
        let frame = wrap_frame(&body).unwrap();
        assert_eq!(
            parse_reply(MideaVersion::V3, &frame, None),
            Ok(MideaReply::Ack { ok: true })
        );

        let body = encode_body(MideaVersion::V3, MESSAGE_CONTROL, &[1], None).unwrap();
        let frame = wrap_frame(&body).unwrap();
        assert_eq!(
            parse_reply(MideaVersion::V3, &frame, None),
            Ok(MideaReply::Ack { ok: false })
        );
    }

    #[test]
    fn keys_never_appear_in_a_debug_render() {
        let key = MideaKeys::from_hex(
            "00112233445566778899aabbccddeeff",
            "ffeeddccbbaa99887766554433221100",
        )
        .unwrap();
        let rendered = format!("{key:?}");
        assert!(!rendered.contains("00112233445566778899aabbccddeeff"));
        assert!(!rendered.contains("ffeeddccbbaa99887766554433221100"));
    }

    #[test]
    fn sealed_credentials_parse_from_json_or_a_pair() {
        let from_json = MideaKeys::from_sealed_json(
            r#"{"token":"00112233445566778899aabbccddeeff","key":"ffeeddccbbaa99887766554433221100"}"#,
        )
        .unwrap();
        assert_eq!(from_json.token()[0], 0x00);
        assert_eq!(from_json.key()[0], 0xff);

        let from_pair = MideaKeys::from_sealed_json(
            "00112233445566778899aabbccddeeff:ffeeddccbbaa99887766554433221100",
        )
        .unwrap();
        assert_eq!(from_pair, from_json);

        assert_eq!(
            MideaKeys::from_sealed_json("not-a-key"),
            Err(MideaError::InvalidKeyMaterial)
        );
        assert_eq!(
            MideaKeys::from_sealed_json("zz:zz"),
            Err(MideaError::InvalidKeyMaterial)
        );
    }

    #[test]
    fn a_v2_frame_of_a_wrong_version_is_refused() {
        let key = keys(0x44);
        let frame = build_status_frame(MideaVersion::V2, &status(), Some(&key)).unwrap();
        assert_eq!(
            parse_reply(MideaVersion::V3, &frame, Some(&key)),
            Err(MideaError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn sanitized_text_drops_control_characters() {
        assert_eq!(sanitize_text("ok\nnext\r"), "ok next");
        assert!(sanitize_text(&"a".repeat(500)).len() <= 200);
    }
}
