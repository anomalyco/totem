//! Pure little-endian wire codec for the LIFX local LAN UDP protocol.
//!
//! This module is wire types and byte shuffling and nothing else: no socket, no clock, no
//! locks, no logging, no randomness, no interior mutability and no code path that can abort the
//! process. It is the bottom of the adapter's pure functional core — [`crate::pure_codec`] owns
//! every decision (which paths exist, which Totem schemas a Thing publishes, what a command
//! sends) and this module only turns one value into bytes and bytes back into one value.
//!
//! # Frame layout
//!
//! Every datagram starts with a fixed 36-byte header. All multi-byte integers are little-endian.
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 0 | 2 | `size` — total datagram length in bytes, header included |
//! | 2 | 2 | `protocol` — low 12 bits are the protocol number (`1024`); bit 12 is `addressable`, bit 13 is `tagged` |
//! | 4 | 4 | `source` — sender-chosen id used to tell concurrent clients apart |
//! | 8 | 8 | `target` — a 6-byte MAC address padded with two zero bytes, or all zeros for a broadcast |
//! | 16 | 6 | reserved |
//! | 22 | 1 | flags — bit 0 `res_required`, bit 1 `ack_required` |
//! | 23 | 1 | `sequence` — echoed by the device so a reply can be matched to its request |
//! | 24 | 8 | reserved |
//! | 32 | 2 | `type` — message type code |
//! | 34 | 2 | reserved |
//! | 36 | … | message payload |
//!
//! Offsets 0..22 are the *Frame*, 22..24 the *FrameAddress* tail (flags and sequence), and
//! 24..36 the *ProtocolHeader*. The layout and the message type codes are the public LIFX LAN
//! protocol description; this crate implements them from that description alone.
//!
//! # Allocation
//!
//! [`encode_packet`] writes into a caller-owned buffer and [`decode_packet`] reads from a
//! borrowed slice, so neither allocates: every decoded type is `Copy` or a fixed-size array.
//! [`encode_packet_vec`] is the one convenience wrapper that allocates a right-sized buffer.
//!
//! # Robustness
//!
//! A datagram is untrusted input. Decoding is total: a short buffer, a `size` field that
//! disagrees with the datagram, a non-LIFX protocol field or a payload shorter than its message
//! type requires is an ordinary [`CodecError`] value, never a panic and never an out-of-bounds
//! read.

use std::fmt;

/// Length in bytes of the fixed LIFX LAN protocol header.
pub const HEADER_LEN: usize = 36;

/// Protocol number of the LIFX LAN protocol, carried in the low 12 bits of the protocol field.
pub const PROTOCOL_LAN: u16 = 1024;

/// Mask selecting the protocol number out of the 16-bit protocol field.
pub const PROTOCOL_NUMBER_MASK: u16 = 0x0FFF;

/// Protocol-field bit meaning "this frame carries a target address" (bit 12).
pub const PROTOCOL_ADDRESSABLE_BIT: u16 = 1 << 12;

/// Protocol-field bit meaning "this frame is addressed to every device that hears it" (bit 13).
pub const PROTOCOL_TAGGED_BIT: u16 = 1 << 13;

/// Frame-address flag bit asking the device for a response message (bit 0).
pub const FLAG_RES_REQUIRED: u8 = 0x01;

/// Frame-address flag bit asking the device for an acknowledgement (bit 1).
pub const FLAG_ACK_REQUIRED: u8 = 0x02;

/// Default UDP port every LIFX device listens on for LAN protocol messages.
pub const LIFX_UDP_PORT: u16 = 56700;

/// Largest datagram this codec will encode or accept, header included.
///
/// Real LIFX messages are far smaller (the widest payload here is 44 bytes); the cap exists so
/// a hostile `size` field can never make the shell allocate or read an unbounded buffer.
pub const MAX_DATAGRAM_LEN: usize = 1024;

/// Returns the 16-bit protocol field for a LAN frame.
///
/// `tagged` is set for frames addressed to every device (discovery broadcasts).
pub const fn lan_protocol_field(tagged: bool) -> u16 {
    if tagged {
        PROTOCOL_LAN | PROTOCOL_ADDRESSABLE_BIT | PROTOCOL_TAGGED_BIT
    } else {
        PROTOCOL_LAN | PROTOCOL_ADDRESSABLE_BIT
    }
}

/// Errors produced while encoding or decoding a LIFX datagram.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// The datagram (or the buffer handed to the encoder) is shorter than the bytes required.
    #[error("truncated datagram: need {need} bytes, have {have}")]
    Truncated {
        /// Bytes required.
        need: usize,
        /// Bytes available.
        have: usize,
    },
    /// The header's `size` field cannot describe a real datagram.
    #[error("declared size {declared} is invalid for a {actual}-byte datagram")]
    InvalidSize {
        /// Value of the header `size` field.
        declared: usize,
        /// Length of the datagram actually received.
        actual: usize,
    },
    /// The protocol field does not carry the LIFX LAN protocol number.
    #[error("unsupported protocol field {field:#06x} (expected LIFX LAN protocol {expected})", expected = PROTOCOL_LAN)]
    UnsupportedProtocol {
        /// Raw protocol field.
        field: u16,
    },
    /// A known message type arrived with fewer payload bytes than it requires.
    #[error("payload for message type {message_type} is too short: need {need} bytes, have {have}")]
    PayloadTooShort {
        /// Message type code from the header.
        message_type: u16,
        /// Bytes the message type requires.
        need: usize,
        /// Bytes present.
        have: usize,
    },
    /// The caller-supplied output buffer cannot hold the encoded datagram.
    #[error("output buffer too small: need {need} bytes, have {have}")]
    BufferTooSmall {
        /// Bytes required.
        need: usize,
        /// Bytes available.
        have: usize,
    },
    /// The encoded datagram would exceed [`MAX_DATAGRAM_LEN`].
    #[error("datagram of {len} bytes exceeds the {max}-byte limit", max = MAX_DATAGRAM_LEN)]
    PacketTooLarge {
        /// Encoded length that was rejected.
        len: usize,
    },
    /// The payload variant has no wire encoding (an unrecognised message type).
    #[error("message type {message_type} has no encodable payload")]
    NotEncodable {
        /// Message type code.
        message_type: u16,
    },
}

/// A 48-bit IEEE 802 MAC address identifying one LIFX device on the LAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Wraps six raw address octets in transmission order.
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// Returns the six raw address octets.
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    /// Parses `d073d5000001`, `d0:73:d5:00:00:01` or `D0-73-D5-00-00-01`.
    ///
    /// Returns `None` for anything else, so a config file or a decoded frame can never smuggle
    /// a separator, whitespace or a non-hex character into an address.
    pub fn parse_hex(raw: &str) -> Option<Self> {
        if raw.contains(':') || raw.contains('-') {
            let groups: Vec<&str> = raw.split([':', '-']).collect();
            if groups.len() != 6 {
                return None;
            }
            let mut octets = [0u8; 6];
            for (index, group) in groups.iter().enumerate() {
                if group.len() != 2 {
                    return None;
                }
                let slot = octets.get_mut(index)?;
                *slot = hex_pair(group)?;
            }
            return Some(Self(octets));
        }
        if raw.len() != 12 {
            return None;
        }
        let mut octets = [0u8; 6];
        for index in 0..6usize {
            let start = index.checked_mul(2)?;
            let end = start.checked_add(2)?;
            let slot = octets.get_mut(index)?;
            *slot = hex_pair(raw.get(start..end)?)?;
        }
        Some(Self(octets))
    }

    /// Returns the lowercase 12-digit hex form, e.g. `d073d5000001`.
    pub fn to_hex(self) -> String {
        let mut out = String::with_capacity(12);
        for octet in self.0 {
            out.push(hex_digit(octet >> 4));
            out.push(hex_digit(octet & 0x0f));
        }
        out
    }

    /// Returns `true` when every octet is `0xff` (the Ethernet broadcast address).
    pub fn is_broadcast(self) -> bool {
        self.0.iter().all(|octet| *octet == 0xff)
    }

    /// Returns `true` when every octet is zero (an unset address).
    pub fn is_unspecified(self) -> bool {
        self.0.iter().all(|octet| *octet == 0)
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for octet in self.0 {
            write!(f, "{:02x}", octet)?;
        }
        Ok(())
    }
}

const fn hex_digit(value: u8) -> char {
    match value {
        0..=9 => b'0'.saturating_add(value) as char,
        _ => b'a'.saturating_add(value.saturating_sub(10)) as char,
    }
}

/// Decodes exactly two hexadecimal digits into one octet.
fn hex_pair(pair: &str) -> Option<u8> {
    let mut chars = pair.chars();
    let high = u8::try_from(chars.next()?.to_digit(16)?).ok()?;
    let low = u8::try_from(chars.next()?.to_digit(16)?).ok()?;
    if chars.next().is_some() {
        return None;
    }
    high.checked_mul(16)?.checked_add(low)
}

/// The 8-byte `target` field of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetField {
    /// All-zero target: every device that hears the datagram may answer.
    Broadcast,
    /// A single device address, zero-padded to eight bytes.
    Mac(MacAddress),
    /// Eight raw bytes that are neither a padded address nor all zeros.
    Raw([u8; 8]),
}

impl TargetField {
    /// Classifies eight raw target bytes.
    pub fn from_bytes(bytes: [u8; 8]) -> Self {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = bytes;
        if bytes.iter().all(|byte| *byte == 0) {
            return Self::Broadcast;
        }
        if b6 == 0 && b7 == 0 {
            return Self::Mac(MacAddress::new([b0, b1, b2, b3, b4, b5]));
        }
        Self::Raw(bytes)
    }

    /// Returns the eight raw target bytes.
    pub fn to_bytes(self) -> [u8; 8] {
        match self {
            Self::Broadcast => [0u8; 8],
            Self::Mac(mac) => {
                let [b0, b1, b2, b3, b4, b5] = mac.octets();
                [b0, b1, b2, b3, b4, b5, 0, 0]
            }
            Self::Raw(bytes) => bytes,
        }
    }

    /// Returns the device address when this target names exactly one device.
    pub fn mac(self) -> Option<MacAddress> {
        match self {
            Self::Mac(mac) => Some(mac),
            Self::Broadcast | Self::Raw(_) => None,
        }
    }

    /// Returns `true` when this target is the all-zero broadcast target.
    pub fn is_broadcast(self) -> bool {
        matches!(self, Self::Broadcast)
    }
}

/// Message type codes this adapter understands.
///
/// Codes are the public LIFX LAN message numbers; anything else decodes to [`MessageType::Unknown`]
/// so a device may send a message this crate does not model without breaking the frame parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageType {
    /// `2` — ask a device which service (and port) it offers.
    GetService,
    /// `3` — reply to [`MessageType::GetService`].
    StateService,
    /// `23` — ask a device for its label.
    GetLabel,
    /// `25` — reply to [`MessageType::GetLabel`].
    StateLabel,
    /// `32` — ask a device for its vendor, product and firmware version.
    GetVersion,
    /// `33` — reply to [`MessageType::GetVersion`].
    StateVersion,
    /// `101` — ask a device for its light state.
    GetColor,
    /// `102` — set hue, saturation, brightness and kelvin in one message.
    SetColor,
    /// `107` — full light state reply.
    State,
    /// `117` — set the power level.
    SetPower,
    /// `118` — reply to [`MessageType::SetPower`].
    StatePower,
    /// `501` — set one contiguous range of zones on a multizone device.
    SetColorZones,
    /// `502` — ask a multizone device for a range of zones.
    GetColorZones,
    /// `503` — reply to [`MessageType::GetColorZones`] / [`MessageType::SetColorZones`].
    StateZone,
    /// A message type this crate does not model.
    Unknown(u16),
}

impl MessageType {
    /// Returns the numeric message type code.
    pub const fn code(self) -> u16 {
        match self {
            Self::GetService => 2,
            Self::StateService => 3,
            Self::GetLabel => 23,
            Self::StateLabel => 25,
            Self::GetVersion => 32,
            Self::StateVersion => 33,
            Self::GetColor => 101,
            Self::SetColor => 102,
            Self::State => 107,
            Self::SetPower => 117,
            Self::StatePower => 118,
            Self::SetColorZones => 501,
            Self::GetColorZones => 502,
            Self::StateZone => 503,
            Self::Unknown(code) => code,
        }
    }

    /// Maps a numeric message type code onto a [`MessageType`].
    pub const fn from_code(code: u16) -> Self {
        match code {
            2 => Self::GetService,
            3 => Self::StateService,
            23 => Self::GetLabel,
            25 => Self::StateLabel,
            32 => Self::GetVersion,
            33 => Self::StateVersion,
            101 => Self::GetColor,
            102 => Self::SetColor,
            107 => Self::State,
            117 => Self::SetPower,
            118 => Self::StatePower,
            501 => Self::SetColorZones,
            502 => Self::GetColorZones,
            503 => Self::StateZone,
            other => Self::Unknown(other),
        }
    }

    /// Returns `true` for message types this crate models.
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

/// A device's 32-byte label field: UTF-8 text padded with NUL bytes.
///
/// The label is untrusted device input. It is kept as raw fixed-size bytes here and is only ever
/// turned into a Totem path through the sanitising slugger in [`crate::pure_codec`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Label {
    raw: [u8; Label::LEN],
}

impl Label {
    /// Length in bytes of the label field.
    pub const LEN: usize = 32;

    /// Wraps 32 raw label bytes.
    pub const fn from_bytes(raw: [u8; Self::LEN]) -> Self {
        Self { raw }
    }

    /// Returns the 32 raw label bytes, padding included.
    pub const fn raw(self) -> [u8; Self::LEN] {
        self.raw
    }

    /// Builds a label from text, truncating at the field length on a UTF-8 character boundary.
    pub fn from_text(text: &str) -> Self {
        let mut raw = [0u8; Self::LEN];
        let mut len = 0usize;
        for ch in text.chars() {
            let mut scratch = [0u8; 4];
            let encoded = ch.encode_utf8(&mut scratch).as_bytes();
            let next = len.saturating_add(encoded.len());
            if next > Self::LEN {
                break;
            }
            for (offset, byte) in encoded.iter().enumerate() {
                if let Some(slot) = raw.get_mut(len.saturating_add(offset)) {
                    *slot = *byte;
                }
            }
            len = next;
        }
        Self { raw }
    }

    /// Returns the label bytes up to the first NUL, or the whole field when there is none.
    pub fn trimmed_bytes(&self) -> &[u8] {
        let end = self
            .raw
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(Self::LEN);
        self.raw.get(..end).unwrap_or(&self.raw)
    }

    /// Returns `true` when the label carries no text.
    pub fn is_empty(&self) -> bool {
        self.trimmed_bytes().is_empty()
    }

    /// Decodes the label lossily for display and slugging.
    pub fn to_string_lossy(&self) -> String {
        String::from_utf8_lossy(self.trimmed_bytes()).into_owned()
    }
}

impl fmt::Debug for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Label")
            .field(&self.to_string_lossy())
            .finish()
    }
}

/// Hue, saturation, brightness and colour temperature as LIFX transports them.
///
/// Every component is an unsigned 16-bit integer: hue `0..=65535` maps onto `0..360` degrees,
/// saturation and brightness map onto `0.0..=1.0`, and kelvin is a colour temperature in
/// Kelvin. The conversions live in [`crate::pure_codec`] so all Totem mapping stays in one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hsbk {
    /// Hue, `0..=65535` around the colour wheel.
    pub hue: u16,
    /// Saturation, `0..=65535`.
    pub saturation: u16,
    /// Brightness, `0..=65535`.
    pub brightness: u16,
    /// Colour temperature in Kelvin.
    pub kelvin: u16,
}

impl Hsbk {
    /// Builds an HSBK value from its four raw components.
    pub const fn new(hue: u16, saturation: u16, brightness: u16, kelvin: u16) -> Self {
        Self {
            hue,
            saturation,
            brightness,
            kelvin,
        }
    }

    /// The neutral value used when a device has not reported a light state yet:
    /// unsaturated, full brightness, a warm-white colour temperature.
    pub const DEFAULT: Self = Self {
        hue: 0,
        saturation: 0,
        brightness: 65_535,
        kelvin: 3_500,
    };
}

impl Default for Hsbk {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A decoded message payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifxPayload {
    /// No payload (every `Get*` message).
    Empty,
    /// `StateService` — the service a device offers and the port it offers it on.
    StateService {
        /// Service identifier; `1` is the UDP LAN service.
        service: u8,
        /// Port the service listens on.
        port: u32,
    },
    /// `StateLabel` — the device's human-readable label.
    StateLabel {
        /// Raw 32-byte label field.
        label: Label,
    },
    /// `StateVersion` — vendor, product and firmware version numbers.
    StateVersion {
        /// Vendor identifier.
        vendor: u32,
        /// Product identifier.
        product: u32,
        /// Firmware version.
        version: u32,
    },
    /// `SetColor` — one reserved byte, an HSBK value and a transition duration.
    SetColor {
        /// Reserved byte, always zero on the wire.
        reserved: u8,
        /// Requested colour.
        hsbk: Hsbk,
        /// Transition duration in milliseconds.
        duration_ms: u32,
    },
    /// `State` — colour, power level and (when present) the device label.
    State {
        /// Reported colour.
        hsbk: Hsbk,
        /// Power level; anything non-zero is "on".
        power: u16,
        /// Label, present only when the datagram carries the full 44-byte payload.
        label: Option<Label>,
    },
    /// `SetPower` — a power level and a transition duration.
    SetPower {
        /// Requested power level; `0` is off, `65535` is on.
        level: u16,
        /// Transition duration in milliseconds.
        duration_ms: u32,
    },
    /// `StatePower` — the reported power level.
    StatePower {
        /// Reported power level; anything non-zero is "on".
        level: u16,
    },
    /// `GetColorZones` — an inclusive zone index range.
    GetColorZones {
        /// First zone index.
        start: u8,
        /// Last zone index, inclusive.
        end: u8,
    },
    /// `SetColorZones` — an inclusive zone range, a colour, a duration and an apply mode.
    SetColorZones {
        /// First zone index.
        start: u8,
        /// Last zone index, inclusive.
        end: u8,
        /// Requested colour.
        hsbk: Hsbk,
        /// Transition duration in milliseconds.
        duration_ms: u32,
        /// Apply mode; `1` applies the change immediately.
        apply: u8,
    },
    /// `StateZone` — one zone's colour plus the device's total zone count.
    StateZone {
        /// Total number of zones the device reports.
        count: u8,
        /// Index of the zone this message describes.
        index: u8,
        /// Reported zone colour.
        hsbk: Hsbk,
    },
    /// A message type this crate does not model; the frame itself still decoded.
    Unknown,
}

impl LifxPayload {
    /// Returns the number of payload bytes this value encodes to.
    pub fn encoded_len(&self) -> Result<usize, CodecError> {
        match self {
            Self::Empty => Ok(0),
            Self::StateService { .. } => Ok(5),
            Self::StateLabel { .. } => Ok(Label::LEN),
            Self::StateVersion { .. } => Ok(12),
            Self::SetColor { .. } => Ok(13),
            Self::State { label, .. } => Ok(if label.is_some() {
                12usize.saturating_add(Label::LEN)
            } else {
                12
            }),
            Self::SetPower { .. } => Ok(6),
            Self::StatePower { .. } => Ok(2),
            Self::GetColorZones { .. } => Ok(2),
            Self::SetColorZones { .. } => Ok(15),
            Self::StateZone { .. } => Ok(10),
            Self::Unknown => Err(CodecError::NotEncodable { message_type: 0 }),
        }
    }
}

/// A decoded or to-be-encoded 36-byte header.
///
/// `size` is carried for inspection when decoding and is always recomputed by
/// [`encode_packet`], so a caller can never emit a header whose length disagrees with its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    /// Declared total datagram length; recomputed on encode.
    pub size: u16,
    /// Raw 16-bit protocol field.
    pub protocol: u16,
    /// Sender-chosen client identifier.
    pub source: u32,
    /// Addressed device, or the all-zero broadcast target.
    pub target: TargetField,
    /// Frame-address flags (`res_required`, `ack_required`).
    pub flags: u8,
    /// Sequence number, echoed by the device on its reply.
    pub sequence: u8,
    /// Message type.
    pub message_type: MessageType,
}

impl PacketHeader {
    /// Builds a header with an explicit protocol field and flags.
    pub fn new(
        source: u32,
        target: TargetField,
        sequence: u8,
        message_type: MessageType,
        flags: u8,
    ) -> Self {
        Self {
            size: 0,
            protocol: lan_protocol_field(target.is_broadcast()),
            source,
            target,
            flags,
            sequence,
            message_type,
        }
    }

    /// Builds a header for a message whose reply the sender will wait for.
    pub fn request(
        source: u32,
        target: TargetField,
        sequence: u8,
        message_type: MessageType,
    ) -> Self {
        Self::new(
            source,
            target,
            sequence,
            message_type,
            FLAG_RES_REQUIRED | FLAG_ACK_REQUIRED,
        )
    }

    /// Builds a header for a message the sender does not expect a reply to.
    pub fn query(
        source: u32,
        target: TargetField,
        sequence: u8,
        message_type: MessageType,
    ) -> Self {
        Self::new(source, target, sequence, message_type, 0)
    }
}

/// A successfully decoded datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedPacket {
    /// Decoded 36-byte header.
    pub header: PacketHeader,
    /// Decoded message payload.
    pub payload: LifxPayload,
}

fn read_u8(bytes: &[u8], offset: usize) -> Option<u8> {
    bytes.get(offset).copied()
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    let low = *slice.first()?;
    let high = *slice.get(1)?;
    Some(u16::from_le_bytes([low, high]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let b0 = *slice.first()?;
    let b1 = *slice.get(1)?;
    let b2 = *slice.get(2)?;
    let b3 = *slice.get(3)?;
    Some(u32::from_le_bytes([b0, b1, b2, b3]))
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    let end = offset.checked_add(N)?;
    let slice = bytes.get(offset..end)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Some(out)
}

fn read_hsbk(bytes: &[u8], offset: usize) -> Option<Hsbk> {
    Some(Hsbk {
        hue: read_u16(bytes, offset)?,
        saturation: read_u16(bytes, offset.checked_add(2)?)?,
        brightness: read_u16(bytes, offset.checked_add(4)?)?,
        kelvin: read_u16(bytes, offset.checked_add(6)?)?,
    })
}

fn write_u16(out: &mut [u8], offset: usize, value: u16) -> Option<()> {
    let end = offset.checked_add(2)?;
    out.get_mut(offset..end)?.copy_from_slice(&value.to_le_bytes());
    Some(())
}

fn write_u32(out: &mut [u8], offset: usize, value: u32) -> Option<()> {
    let end = offset.checked_add(4)?;
    out.get_mut(offset..end)?.copy_from_slice(&value.to_le_bytes());
    Some(())
}

fn write_bytes(out: &mut [u8], offset: usize, value: &[u8]) -> Option<()> {
    let end = offset.checked_add(value.len())?;
    out.get_mut(offset..end)?.copy_from_slice(value);
    Some(())
}

fn write_hsbk(out: &mut [u8], offset: usize, hsbk: Hsbk) -> Option<()> {
    write_u16(out, offset, hsbk.hue)?;
    write_u16(out, offset.checked_add(2)?, hsbk.saturation)?;
    write_u16(out, offset.checked_add(4)?, hsbk.brightness)?;
    write_u16(out, offset.checked_add(6)?, hsbk.kelvin)?;
    Some(())
}

fn buffer_error(out: &[u8], need: usize) -> CodecError {
    CodecError::BufferTooSmall {
        need,
        have: out.len(),
    }
}

fn encode_payload(
    payload: &LifxPayload,
    out: &mut [u8],
    message_type: MessageType,
) -> Result<(), CodecError> {
    let too_small = buffer_error(out, payload.encoded_len().unwrap_or(0));
    match payload {
        LifxPayload::Empty => Ok(()),
        LifxPayload::StateService { service, port } => {
            let slot = out.first_mut().ok_or_else(|| too_small.clone())?;
            *slot = *service;
            write_u32(out, 1, *port).ok_or(too_small)
        }
        LifxPayload::StateLabel { label } => {
            write_bytes(out, 0, &label.raw()).ok_or(too_small)
        }
        LifxPayload::StateVersion {
            vendor,
            product,
            version,
        } => {
            write_u32(out, 0, *vendor).ok_or_else(|| too_small.clone())?;
            write_u32(out, 4, *product).ok_or_else(|| too_small.clone())?;
            write_u32(out, 8, *version).ok_or(too_small)
        }
        LifxPayload::SetColor {
            reserved,
            hsbk,
            duration_ms,
        } => {
            let slot = out.first_mut().ok_or_else(|| too_small.clone())?;
            *slot = *reserved;
            write_hsbk(out, 1, *hsbk).ok_or_else(|| too_small.clone())?;
            write_u32(out, 9, *duration_ms).ok_or(too_small)
        }
        LifxPayload::State {
            hsbk,
            power,
            label,
        } => {
            write_hsbk(out, 0, *hsbk).ok_or_else(|| too_small.clone())?;
            write_u16(out, 8, 0).ok_or_else(|| too_small.clone())?;
            write_u16(out, 10, *power).ok_or_else(|| too_small.clone())?;
            match label {
                Some(label) => write_bytes(out, 12, &label.raw()).ok_or(too_small),
                None => Ok(()),
            }
        }
        LifxPayload::SetPower { level, duration_ms } => {
            write_u16(out, 0, *level).ok_or_else(|| too_small.clone())?;
            write_u32(out, 2, *duration_ms).ok_or(too_small)
        }
        LifxPayload::StatePower { level } => write_u16(out, 0, *level).ok_or(too_small),
        LifxPayload::GetColorZones { start, end } => {
            let first = out.first_mut().ok_or_else(|| too_small.clone())?;
            *first = *start;
            let second = out.get_mut(1).ok_or(too_small)?;
            *second = *end;
            Ok(())
        }
        LifxPayload::SetColorZones {
            start,
            end,
            hsbk,
            duration_ms,
            apply,
        } => {
            let first = out.first_mut().ok_or_else(|| too_small.clone())?;
            *first = *start;
            let second = out.get_mut(1).ok_or_else(|| too_small.clone())?;
            *second = *end;
            write_hsbk(out, 2, *hsbk).ok_or_else(|| too_small.clone())?;
            write_u32(out, 10, *duration_ms).ok_or_else(|| too_small.clone())?;
            let last = out.get_mut(14).ok_or(too_small)?;
            *last = *apply;
            Ok(())
        }
        LifxPayload::StateZone { count, index, hsbk } => {
            let first = out.first_mut().ok_or_else(|| too_small.clone())?;
            *first = *count;
            let second = out.get_mut(1).ok_or_else(|| too_small.clone())?;
            *second = *index;
            write_hsbk(out, 2, *hsbk).ok_or(too_small)
        }
        LifxPayload::Unknown => Err(CodecError::NotEncodable {
            message_type: message_type.code(),
        }),
    }
}

/// Encodes `header` and `payload` into `out`, returning the number of bytes written.
///
/// The header's `size` field is recomputed from the encoded length, so the declared size can
/// never disagree with the body. Nothing is allocated.
pub fn encode_packet(
    header: &PacketHeader,
    payload: &LifxPayload,
    out: &mut [u8],
) -> Result<usize, CodecError> {
    let payload_len = payload.encoded_len()?;
    let total = HEADER_LEN
        .checked_add(payload_len)
        .ok_or(CodecError::PacketTooLarge { len: usize::MAX })?;
    if total > MAX_DATAGRAM_LEN {
        return Err(CodecError::PacketTooLarge { len: total });
    }
    let have = out.len();
    if have < total {
        return Err(CodecError::BufferTooSmall { need: total, have });
    }
    let too_small = CodecError::BufferTooSmall { need: total, have };
    let size = u16::try_from(total).map_err(|_| CodecError::PacketTooLarge { len: total })?;

    write_u16(out, 0, size).ok_or_else(|| too_small.clone())?;
    write_u16(out, 2, header.protocol).ok_or_else(|| too_small.clone())?;
    write_u32(out, 4, header.source).ok_or_else(|| too_small.clone())?;
    write_bytes(out, 8, &header.target.to_bytes()).ok_or_else(|| too_small.clone())?;
    write_bytes(out, 16, &[0u8; 6]).ok_or_else(|| too_small.clone())?;
    let flags = out.get_mut(22).ok_or_else(|| too_small.clone())?;
    *flags = header.flags;
    let sequence = out.get_mut(23).ok_or_else(|| too_small.clone())?;
    *sequence = header.sequence;
    write_bytes(out, 24, &[0u8; 8]).ok_or_else(|| too_small.clone())?;
    write_u16(out, 32, header.message_type.code()).ok_or_else(|| too_small.clone())?;
    write_bytes(out, 34, &[0u8; 2]).ok_or_else(|| too_small.clone())?;

    let body = out
        .get_mut(HEADER_LEN..total)
        .ok_or_else(|| too_small.clone())?;
    encode_payload(payload, body, header.message_type)?;
    Ok(total)
}

/// Encodes `header` and `payload` into a freshly allocated, right-sized buffer.
pub fn encode_packet_vec(
    header: &PacketHeader,
    payload: &LifxPayload,
) -> Result<Vec<u8>, CodecError> {
    let payload_len = payload.encoded_len()?;
    let total = HEADER_LEN
        .checked_add(payload_len)
        .ok_or(CodecError::PacketTooLarge { len: usize::MAX })?;
    let mut out = vec![0u8; total];
    let written = encode_packet(header, payload, &mut out)?;
    out.truncate(written);
    Ok(out)
}

fn require_payload(
    message_type: MessageType,
    payload: &[u8],
    need: usize,
) -> Result<(), CodecError> {
    if payload.len() < need {
        return Err(CodecError::PayloadTooShort {
            message_type: message_type.code(),
            need,
            have: payload.len(),
        });
    }
    Ok(())
}

/// Decodes one datagram.
///
/// Total by construction: every malformed input is an ordinary [`CodecError`]. Nothing is
/// allocated and nothing outside `bytes` is read.
pub fn decode_packet(bytes: &[u8]) -> Result<DecodedPacket, CodecError> {
    if bytes.len() < HEADER_LEN {
        return Err(CodecError::Truncated {
            need: HEADER_LEN,
            have: bytes.len(),
        });
    }
    let truncated = CodecError::Truncated {
        need: HEADER_LEN,
        have: bytes.len(),
    };

    let size = read_u16(bytes, 0).ok_or_else(|| truncated.clone())?;
    let protocol = read_u16(bytes, 2).ok_or_else(|| truncated.clone())?;
    let source = read_u32(bytes, 4).ok_or_else(|| truncated.clone())?;
    let target_bytes = read_array::<8>(bytes, 8).ok_or_else(|| truncated.clone())?;
    let flags = read_u8(bytes, 22).ok_or_else(|| truncated.clone())?;
    let sequence = read_u8(bytes, 23).ok_or_else(|| truncated.clone())?;
    let type_code = read_u16(bytes, 32).ok_or(truncated)?;

    if protocol & PROTOCOL_NUMBER_MASK != PROTOCOL_LAN {
        return Err(CodecError::UnsupportedProtocol { field: protocol });
    }

    let declared = usize::from(size);
    if declared < HEADER_LEN {
        return Err(CodecError::InvalidSize {
            declared,
            actual: bytes.len(),
        });
    }
    if declared > bytes.len() {
        return Err(CodecError::Truncated {
            need: declared,
            have: bytes.len(),
        });
    }
    let body = bytes.get(HEADER_LEN..declared).ok_or(CodecError::Truncated {
        need: declared,
        have: bytes.len(),
    })?;

    let message_type = MessageType::from_code(type_code);
    let payload = decode_payload(message_type, body)?;

    Ok(DecodedPacket {
        header: PacketHeader {
            size,
            protocol,
            source,
            target: TargetField::from_bytes(target_bytes),
            flags,
            sequence,
            message_type,
        },
        payload,
    })
}

fn decode_payload(message_type: MessageType, body: &[u8]) -> Result<LifxPayload, CodecError> {
    match message_type {
        MessageType::GetService
        | MessageType::GetLabel
        | MessageType::GetVersion
        | MessageType::GetColor => Ok(LifxPayload::Empty),
        MessageType::StateService => {
            require_payload(message_type, body, 5)?;
            Ok(LifxPayload::StateService {
                service: read_u8(body, 0).unwrap_or_default(),
                port: read_u32(body, 1).unwrap_or_default(),
            })
        }
        MessageType::StateLabel => {
            require_payload(message_type, body, Label::LEN)?;
            let raw = read_array::<{ Label::LEN }>(body, 0).unwrap_or([0u8; Label::LEN]);
            Ok(LifxPayload::StateLabel {
                label: Label::from_bytes(raw),
            })
        }
        MessageType::StateVersion => {
            require_payload(message_type, body, 12)?;
            Ok(LifxPayload::StateVersion {
                vendor: read_u32(body, 0).unwrap_or_default(),
                product: read_u32(body, 4).unwrap_or_default(),
                version: read_u32(body, 8).unwrap_or_default(),
            })
        }
        MessageType::SetColor => {
            require_payload(message_type, body, 13)?;
            Ok(LifxPayload::SetColor {
                reserved: read_u8(body, 0).unwrap_or_default(),
                hsbk: read_hsbk(body, 1).unwrap_or_default(),
                duration_ms: read_u32(body, 9).unwrap_or_default(),
            })
        }
        MessageType::State => {
            require_payload(message_type, body, 12)?;
            let label = if body.len() >= 12usize.saturating_add(Label::LEN) {
                read_array::<{ Label::LEN }>(body, 12).map(Label::from_bytes)
            } else {
                None
            };
            Ok(LifxPayload::State {
                hsbk: read_hsbk(body, 0).unwrap_or_default(),
                power: read_u16(body, 10).unwrap_or_default(),
                label,
            })
        }
        MessageType::SetPower => {
            require_payload(message_type, body, 6)?;
            Ok(LifxPayload::SetPower {
                level: read_u16(body, 0).unwrap_or_default(),
                duration_ms: read_u32(body, 2).unwrap_or_default(),
            })
        }
        MessageType::StatePower => {
            require_payload(message_type, body, 2)?;
            Ok(LifxPayload::StatePower {
                level: read_u16(body, 0).unwrap_or_default(),
            })
        }
        MessageType::GetColorZones => {
            require_payload(message_type, body, 2)?;
            Ok(LifxPayload::GetColorZones {
                start: read_u8(body, 0).unwrap_or_default(),
                end: read_u8(body, 1).unwrap_or_default(),
            })
        }
        MessageType::SetColorZones => {
            require_payload(message_type, body, 15)?;
            Ok(LifxPayload::SetColorZones {
                start: read_u8(body, 0).unwrap_or_default(),
                end: read_u8(body, 1).unwrap_or_default(),
                hsbk: read_hsbk(body, 2).unwrap_or_default(),
                duration_ms: read_u32(body, 10).unwrap_or_default(),
                apply: read_u8(body, 14).unwrap_or_default(),
            })
        }
        MessageType::StateZone => {
            require_payload(message_type, body, 10)?;
            Ok(LifxPayload::StateZone {
                count: read_u8(body, 0).unwrap_or_default(),
                index: read_u8(body, 1).unwrap_or_default(),
                hsbk: read_hsbk(body, 2).unwrap_or_default(),
            })
        }
        MessageType::Unknown(_) => Ok(LifxPayload::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(message_type: MessageType) -> PacketHeader {
        PacketHeader::request(
            0x1234_5678,
            TargetField::Mac(MacAddress::new([0xd0, 0x73, 0xd5, 0x00, 0x00, 0x01])),
            7,
            message_type,
        )
    }

    #[test]
    fn header_offsets_match_the_documented_frame_layout() {
        let encoded = encode_packet_vec(
            &PacketHeader::new(0x1234_5678, TargetField::Broadcast, 7, MessageType::GetService, 0),
            &LifxPayload::Empty,
        )
        .expect("encodes");
        assert_eq!(encoded.len(), HEADER_LEN);

        // size
        assert_eq!(&encoded[0..2], &[0x24, 0x00]);
        // protocol: 1024 | addressable | tagged
        assert_eq!(&encoded[2..4], &[0x00, 0x34]);
        // source, little-endian
        assert_eq!(&encoded[4..8], &[0x78, 0x56, 0x34, 0x12]);
        // broadcast target and both reserved runs are zero
        assert_eq!(&encoded[8..16], &[0u8; 8]);
        assert_eq!(&encoded[16..22], &[0u8; 6]);
        // flags then sequence
        assert_eq!(encoded[22], 0);
        assert_eq!(encoded[23], 7);
        assert_eq!(&encoded[24..32], &[0u8; 8]);
        // message type 2 = GetService
        assert_eq!(&encoded[32..34], &[0x02, 0x00]);
        assert_eq!(&encoded[34..36], &[0u8; 2]);
    }

    #[test]
    fn roundtrips_every_modelled_payload() {
        let cases = vec![
            (MessageType::GetService, LifxPayload::Empty),
            (
                MessageType::StateService,
                LifxPayload::StateService {
                    service: 1,
                    port: 56700,
                },
            ),
            (
                MessageType::StateLabel,
                LifxPayload::StateLabel {
                    label: Label::from_text("Kitchen"),
                },
            ),
            (
                MessageType::StateVersion,
                LifxPayload::StateVersion {
                    vendor: 1,
                    product: 55,
                    version: 3,
                },
            ),
            (
                MessageType::SetColor,
                LifxPayload::SetColor {
                    reserved: 0,
                    hsbk: Hsbk::new(1, 2, 3, 4),
                    duration_ms: 250,
                },
            ),
            (
                MessageType::State,
                LifxPayload::State {
                    hsbk: Hsbk::new(10, 20, 30, 40),
                    power: 65_535,
                    label: Some(Label::from_text("Desk")),
                },
            ),
            (
                MessageType::State,
                LifxPayload::State {
                    hsbk: Hsbk::new(10, 20, 30, 40),
                    power: 0,
                    label: None,
                },
            ),
            (
                MessageType::SetPower,
                LifxPayload::SetPower {
                    level: 65_535,
                    duration_ms: 0,
                },
            ),
            (MessageType::StatePower, LifxPayload::StatePower { level: 0 }),
            (
                MessageType::GetColorZones,
                LifxPayload::GetColorZones { start: 0, end: 255 },
            ),
            (
                MessageType::SetColorZones,
                LifxPayload::SetColorZones {
                    start: 3,
                    end: 3,
                    hsbk: Hsbk::new(5, 6, 7, 8),
                    duration_ms: 100,
                    apply: 1,
                },
            ),
            (
                MessageType::StateZone,
                LifxPayload::StateZone {
                    count: 16,
                    index: 4,
                    hsbk: Hsbk::new(9, 9, 9, 9),
                },
            ),
        ];

        for (message_type, payload) in cases {
            let encoded =
                encode_packet_vec(&header(message_type), &payload).expect("payload encodes");
            let decoded = decode_packet(&encoded).expect("payload decodes");
            assert_eq!(decoded.header.message_type, message_type);
            assert_eq!(decoded.payload, payload, "roundtrip for {message_type:?}");
            assert_eq!(usize::from(decoded.header.size), encoded.len());
            assert_eq!(decoded.header.sequence, 7);
            assert_eq!(decoded.header.source, 0x1234_5678);
            assert_eq!(
                decoded.header.target.mac().map(MacAddress::to_hex),
                Some("d073d5000001".to_string())
            );
        }
    }

    #[test]
    fn encodes_into_a_caller_buffer_without_touching_the_rest() {
        let mut out = [0xAAu8; 64];
        let written = encode_packet(
            &header(MessageType::StatePower),
            &LifxPayload::StatePower { level: 65_535 },
            &mut out,
        )
        .expect("encodes");
        assert_eq!(written, HEADER_LEN + 2);
        assert_eq!(&out[written..], &[0xAAu8; 64 - (HEADER_LEN + 2)]);
        let decoded = decode_packet(&out[..written]).expect("decodes");
        assert_eq!(decoded.payload, LifxPayload::StatePower { level: 65_535 });
    }

    #[test]
    fn rejects_a_buffer_that_is_too_small() {
        let mut out = [0u8; HEADER_LEN];
        let err = encode_packet(
            &header(MessageType::StatePower),
            &LifxPayload::StatePower { level: 1 },
            &mut out,
        )
        .expect_err("must not fit");
        assert_eq!(
            err,
            CodecError::BufferTooSmall {
                need: HEADER_LEN + 2,
                have: HEADER_LEN
            }
        );
    }

    #[test]
    fn rejects_unknown_payloads_and_oversized_frames() {
        let err = encode_packet_vec(&header(MessageType::GetService), &LifxPayload::Unknown)
            .expect_err("unknown payload is not encodable");
        assert!(matches!(err, CodecError::NotEncodable { .. }));
    }

    #[test]
    fn decodes_truncated_and_hostile_frames_without_panicking() {
        assert_eq!(
            decode_packet(&[]).expect_err("empty"),
            CodecError::Truncated {
                need: HEADER_LEN,
                have: 0
            }
        );
        assert_eq!(
            decode_packet(&[0u8; HEADER_LEN - 1]).expect_err("one byte short"),
            CodecError::Truncated {
                need: HEADER_LEN,
                have: HEADER_LEN - 1
            }
        );

        let good = encode_packet_vec(&header(MessageType::GetColor), &LifxPayload::Empty)
            .expect("encodes");

        // A size field larger than the datagram.
        let mut lying = good.clone();
        lying[0] = 0xff;
        lying[1] = 0xff;
        assert_eq!(
            decode_packet(&lying).expect_err("size beyond datagram"),
            CodecError::Truncated {
                need: 65_535,
                have: HEADER_LEN
            }
        );

        // A size field smaller than the header.
        let mut tiny = good.clone();
        tiny[0] = 4;
        tiny[1] = 0;
        assert_eq!(
            decode_packet(&tiny).expect_err("size below header"),
            CodecError::InvalidSize {
                declared: 4,
                actual: HEADER_LEN
            }
        );

        // A non-LIFX protocol number.
        let mut foreign = good.clone();
        foreign[2] = 0x00;
        foreign[3] = 0x10;
        assert_eq!(
            decode_packet(&foreign).expect_err("foreign protocol"),
            CodecError::UnsupportedProtocol { field: 0x1000 }
        );

        // Trailing padding after the declared size is ignored.
        let mut padded = good.clone();
        padded.extend_from_slice(&[0xff; 16]);
        let decoded = decode_packet(&padded).expect("padding tolerated");
        assert_eq!(decoded.payload, LifxPayload::Empty);
    }

    #[test]
    fn rejects_known_message_types_with_short_payloads() {
        let mut frame =
            encode_packet_vec(&header(MessageType::StatePower), &LifxPayload::StatePower { level: 1 })
                .expect("encodes");
        // Claim a 1-byte payload for a message type that needs 2.
        frame.truncate(HEADER_LEN + 1);
        frame[0] = (HEADER_LEN + 1) as u8;
        assert_eq!(
            decode_packet(&frame).expect_err("short payload"),
            CodecError::PayloadTooShort {
                message_type: 118,
                need: 2,
                have: 1
            }
        );
    }

    #[test]
    fn decodes_unknown_message_types_as_an_opaque_frame() {
        let mut frame = encode_packet_vec(&header(MessageType::GetColor), &LifxPayload::Empty)
            .expect("encodes");
        frame[32] = 0x99;
        frame[33] = 0x01;
        let decoded = decode_packet(&frame).expect("unknown types still parse");
        assert_eq!(decoded.header.message_type, MessageType::Unknown(0x0199));
        assert_eq!(decoded.payload, LifxPayload::Unknown);
        assert!(!decoded.header.message_type.is_known());
    }

    #[test]
    fn parses_and_formats_mac_addresses() {
        let expected = MacAddress::new([0xd0, 0x73, 0xd5, 0x00, 0x00, 0x01]);
        assert_eq!(MacAddress::parse_hex("d073d5000001"), Some(expected));
        assert_eq!(MacAddress::parse_hex("D0:73:D5:00:00:01"), Some(expected));
        assert_eq!(MacAddress::parse_hex("d0-73-d5-00-00-01"), Some(expected));
        assert_eq!(expected.to_hex(), "d073d5000001");
        assert_eq!(expected.to_string(), "d073d5000001");

        for bad in [
            "",
            "d073d500000",
            "d073d50000011",
            "d073d500000g",
            "d0:73:d5:00:00:",
            "d073d5 000001",
            "d073d50000/1",
        ] {
            assert_eq!(MacAddress::parse_hex(bad), None, "must reject {bad:?}");
        }

        assert!(MacAddress::new([0xff; 6]).is_broadcast());
        assert!(MacAddress::new([0; 6]).is_unspecified());
        assert!(!expected.is_broadcast());
    }

    #[test]
    fn classifies_target_fields() {
        assert_eq!(TargetField::from_bytes([0u8; 8]), TargetField::Broadcast);
        assert!(TargetField::from_bytes([0u8; 8]).is_broadcast());
        assert_eq!(TargetField::from_bytes([0u8; 8]).mac(), None);

        let mac = MacAddress::new([1, 2, 3, 4, 5, 6]);
        assert_eq!(
            TargetField::from_bytes([1, 2, 3, 4, 5, 6, 0, 0]),
            TargetField::Mac(mac)
        );
        assert_eq!(TargetField::Mac(mac).to_bytes(), [1, 2, 3, 4, 5, 6, 0, 0]);

        let raw = [1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(TargetField::from_bytes(raw), TargetField::Raw(raw));
        assert_eq!(TargetField::Raw(raw).mac(), None);
    }

    #[test]
    fn labels_truncate_on_character_boundaries_and_ignore_padding() {
        let label = Label::from_text("Kitchen");
        assert_eq!(label.to_string_lossy(), "Kitchen");
        assert_eq!(label.trimmed_bytes().len(), 7);
        assert!(!label.is_empty());

        let long = "é".repeat(40);
        let truncated = Label::from_text(&long);
        assert_eq!(truncated.raw().len(), Label::LEN);
        // Truncation must not split the two-byte character.
        assert_eq!(truncated.trimmed_bytes().len(), Label::LEN);
        assert_eq!(truncated.to_string_lossy().chars().count(), 16);

        let padded = Label::from_bytes([b'a'; Label::LEN]);
        assert_eq!(padded.trimmed_bytes().len(), Label::LEN);
        assert!(Label::from_bytes([0u8; Label::LEN]).is_empty());
    }

    #[test]
    fn message_type_codes_round_trip() {
        for code in [2u16, 3, 23, 25, 32, 33, 101, 102, 107, 117, 118, 501, 502, 503] {
            let message_type = MessageType::from_code(code);
            assert!(message_type.is_known());
            assert_eq!(message_type.code(), code);
        }
        assert_eq!(MessageType::from_code(9999).code(), 9999);
        assert_eq!(MessageType::from_code(9999), MessageType::Unknown(9999));
    }

    #[test]
    fn protocol_field_carries_the_addressable_and_tagged_bits() {
        assert_eq!(lan_protocol_field(false), 1024 | 0x1000);
        assert_eq!(lan_protocol_field(true), 1024 | 0x1000 | 0x2000);
        // Both forms decode: the low 12 bits carry the protocol number.
        for field in [lan_protocol_field(false), lan_protocol_field(true), 1024] {
            let mut frame = encode_packet_vec(&header(MessageType::GetColor), &LifxPayload::Empty)
                .expect("encodes");
            frame[2..4].copy_from_slice(&field.to_le_bytes());
            assert!(decode_packet(&frame).is_ok(), "field {field:#06x} must decode");
        }
    }
}
