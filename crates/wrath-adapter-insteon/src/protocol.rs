//! Clean-room Insteon 2413S Serial PLM binary framing and [`InsteonPlmCodec`].
//!
//! Wire format reference: public Insteon Modem Developer's Guide (2413S PowerLinc Modem).
//! Every PLM frame starts with STX (`0x02`) followed by a 1-byte PLM command identifier.

use std::fmt;
use std::str::FromStr;

use bytes::{Buf, BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use wrath_adapter_sdk::traits::UnitFloat;
use wrath_adapter_sdk::{FrameCodec, SdkError, SdkResult};

/// PLM Start-Of-Text frame sync byte.
pub const STX: u8 = 0x02;
/// PLM positive acknowledgment byte.
pub const PLM_ACK: u8 = 0x06;
/// PLM negative acknowledgment byte.
pub const PLM_NAK: u8 = 0x15;

// PLM Command IDs (Host <-> 2413S Modem)
pub const PLM_CMD_STANDARD_RECEIVED: u8 = 0x50;
pub const PLM_CMD_EXTENDED_RECEIVED: u8 = 0x51;
pub const PLM_CMD_X10_RECEIVED: u8 = 0x52;
pub const PLM_CMD_ALL_LINKING_COMPLETED: u8 = 0x53;
pub const PLM_CMD_BUTTON_EVENT: u8 = 0x54;
pub const PLM_CMD_USER_RESET: u8 = 0x55;
pub const PLM_CMD_ALL_LINK_CLEANUP_FAILURE: u8 = 0x56;
pub const PLM_CMD_ALL_LINK_RECORD_RESPONSE: u8 = 0x57;
pub const PLM_CMD_ALL_LINK_CLEANUP_STATUS: u8 = 0x58;
pub const PLM_CMD_GET_IM_INFO: u8 = 0x60;
pub const PLM_CMD_SEND_INSTEON_MESSAGE: u8 = 0x62;
pub const PLM_CMD_GET_FIRST_ALL_LINK_RECORD: u8 = 0x69;
pub const PLM_CMD_GET_NEXT_ALL_LINK_RECORD: u8 = 0x6A;

// Insteon Application Command Bytes (cmd1)
pub const CMD_ID_REQUEST: u8 = 0x10;
pub const CMD_LIGHT_ON: u8 = 0x11;
pub const CMD_LIGHT_FAST_ON: u8 = 0x12;
pub const CMD_LIGHT_OFF: u8 = 0x13;
pub const CMD_LIGHT_FAST_OFF: u8 = 0x14;
pub const CMD_STATUS_REQUEST: u8 = 0x19;
pub const CMD_THERMOSTAT_STATUS: u8 = 0x6A;
pub const CMD_THERMOSTAT_CONTROL: u8 = 0x6B;
pub const CMD_THERMOSTAT_COOL_SETPOINT: u8 = 0x6C;
pub const CMD_THERMOSTAT_HEAT_SETPOINT: u8 = 0x6D;
pub const CMD_THERMOSTAT_TEMP_CHANGE: u8 = 0x6E;
pub const CMD_THERMOSTAT_HUMIDITY_CHANGE: u8 = 0x6F;
pub const CMD_THERMOSTAT_MODE_CHANGE: u8 = 0x70;

/// 3-byte Insteon hardware address (e.g. `11.22.33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InsteonAddress(pub [u8; 3]);

impl InsteonAddress {
    /// Creates a new 3-byte Insteon address.
    pub const fn new(a: u8, b: u8, c: u8) -> Self {
        Self([a, b, c])
    }

    /// Returns the raw 3-byte representation.
    pub const fn as_bytes(&self) -> &[u8; 3] {
        &self.0
    }
}

impl fmt::Display for InsteonAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02x}.{:02x}.{:02x}", self.0[0], self.0[1], self.0[2])
    }
}

impl FromStr for InsteonAddress {
    type Err = SdkError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let parts = if s.len() == 6 && s.is_ascii() {
            vec![&s[..2], &s[2..4], &s[4..]]
        } else {
            s.split('.').collect()
        };
        if parts.len() != 3 {
            return Err(SdkError::Protocol(format!(
                "invalid Insteon address '{s}': expected xx.yy.zz or xxyyzz"
            )));
        }
        let mut bytes = [0u8; 3];
        for (idx, part) in parts.iter().enumerate() {
            if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(SdkError::Protocol(format!(
                    "invalid Insteon address octet '{part}' in '{s}'"
                )));
            }
            bytes[idx] = u8::from_str_radix(part, 16).map_err(|_| {
                SdkError::Protocol(format!("invalid hex octet '{part}' in '{s}'"))
            })?;
        }
        Ok(Self(bytes))
    }
}

/// Insteon message type encoded in bits 7..5 of the message flags byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Direct = 0b000,
    DirectAck = 0b001,
    GroupCleanup = 0b010,
    GroupCleanupAck = 0b011,
    Broadcast = 0b100,
    DirectNak = 0b101,
    GroupBroadcast = 0b110,
    GroupCleanupNak = 0b111,
}

impl MessageType {
    /// Extracts the 3-bit message type from a flags byte.
    pub const fn from_flags(flags: u8) -> Self {
        match (flags >> 5) & 0x07 {
            0b000 => Self::Direct,
            0b001 => Self::DirectAck,
            0b010 => Self::GroupCleanup,
            0b011 => Self::GroupCleanupAck,
            0b100 => Self::Broadcast,
            0b101 => Self::DirectNak,
            0b110 => Self::GroupBroadcast,
            _ => Self::GroupCleanupNak,
        }
    }
}

/// Bit-packed Insteon message flags byte (`[type:3][extended:1][hops_left:2][max_hops:2]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageFlags(pub u8);

impl MessageFlags {
    /// Standard direct message with 3 hops remaining and 3 max hops (`0x0F`).
    pub const fn direct_standard() -> Self {
        Self(0x0F)
    }

    /// Extended direct message with 3 hops remaining and 3 max hops (`0x1F`).
    pub const fn direct_extended() -> Self {
        Self(0x1F)
    }

    /// Returns the decoded [`MessageType`].
    pub const fn message_type(self) -> MessageType {
        MessageType::from_flags(self.0)
    }

    /// Returns `true` when the extended-message bit (`0x10`) is set.
    pub const fn is_extended(self) -> bool {
        (self.0 & 0x10) != 0
    }

    /// Returns the remaining hop count (`0..=3`).
    pub const fn hops_left(self) -> u8 {
        (self.0 >> 2) & 0x03
    }

    /// Returns the maximum hop count (`0..=3`).
    pub const fn max_hops(self) -> u8 {
        self.0 & 0x03
    }

    /// Checks structural invariants of an inbound `0x50`/`0x51` flags byte.
    pub const fn is_valid_received(self, expected_extended: bool) -> bool {
        self.is_extended() == expected_extended && self.hops_left() <= self.max_hops()
    }

    /// Checks structural invariants of an echoed `0x62` send-message flags byte.
    pub const fn is_valid_send(self) -> bool {
        self.hops_left() <= self.max_hops()
            && matches!(
                self.message_type(),
                MessageType::Direct | MessageType::Broadcast | MessageType::GroupBroadcast
            )
    }
}

/// Decoded `0x57` ALL-Link Database (ALDB) record from the PLM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllLinkRecord {
    pub record_flags: u8,
    pub group: u8,
    pub address: InsteonAddress,
    pub link_data: [u8; 3],
}

impl AllLinkRecord {
    /// Returns `true` if bit 7 (`0x80`, In-Use) is set.
    pub const fn is_in_use(&self) -> bool {
        (self.record_flags & 0x80) != 0
    }

    /// Returns `true` if bit 6 (`0x40`, IM is Controller) is set.
    pub const fn is_controller(&self) -> bool {
        (self.record_flags & 0x40) != 0
    }

    /// Returns `true` if the PLM is a responder to this device (`!is_controller()`).
    pub const fn is_responder(&self) -> bool {
        !self.is_controller()
    }
}

/// Decoded `0x50` Insteon Standard Message Received (11 wire bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StandardMessage {
    pub from: InsteonAddress,
    pub to: InsteonAddress,
    pub flags: MessageFlags,
    pub cmd1: u8,
    pub cmd2: u8,
}

/// Decoded `0x51` Insteon Extended Message Received (25 wire bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtendedMessage {
    pub from: InsteonAddress,
    pub to: InsteonAddress,
    pub flags: MessageFlags,
    pub cmd1: u8,
    pub cmd2: u8,
    pub user_data: [u8; 14],
}

/// Typed Insteon 2413S PLM binary frame (both outbound requests and inbound frames).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlmFrame {
    /// Host -> PLM (`0x02, 0x60`).
    GetImInfoRequest,
    /// PLM -> Host (`0x02, 0x60, id[3], devcat, subcat, firmware, ack/nak`).
    GetImInfoResponse {
        address: InsteonAddress,
        devcat: u8,
        subcat: u8,
        firmware: u8,
        ack: bool,
    },
    /// Host -> PLM (`0x02, 0x69`).
    GetFirstAllLinkRecordRequest,
    /// PLM -> Host (`0x02, 0x69, ack/nak`).
    GetFirstAllLinkRecordResponse { ack: bool },
    /// Host -> PLM (`0x02, 0x6A`).
    GetNextAllLinkRecordRequest,
    /// PLM -> Host (`0x02, 0x6A, ack/nak`).
    GetNextAllLinkRecordResponse { ack: bool },
    /// PLM -> Host (`0x02, 0x57, flags, group, addr[3], data[3]`).
    AllLinkRecordResponse(AllLinkRecord),
    /// Host -> PLM (`0x02, 0x62, to[3], flags, cmd1, cmd2`).
    SendStandardMessage {
        to: InsteonAddress,
        flags: MessageFlags,
        cmd1: u8,
        cmd2: u8,
    },
    /// Host -> PLM (`0x02, 0x62, to[3], flags, cmd1, cmd2, user_data[14]`).
    SendExtendedMessage {
        to: InsteonAddress,
        flags: MessageFlags,
        cmd1: u8,
        cmd2: u8,
        user_data: [u8; 14],
    },
    /// PLM -> Host (`0x02, 0x62, to[3], flags, cmd1, cmd2, ack/nak`).
    SendStandardMessageAck {
        to: InsteonAddress,
        flags: MessageFlags,
        cmd1: u8,
        cmd2: u8,
        ack: bool,
    },
    /// PLM -> Host (`0x02, 0x62, to[3], flags, cmd1, cmd2, user_data[14], ack/nak`).
    SendExtendedMessageAck {
        to: InsteonAddress,
        flags: MessageFlags,
        cmd1: u8,
        cmd2: u8,
        user_data: [u8; 14],
        ack: bool,
    },
    /// PLM -> Host (`0x02, 0x50, from[3], to[3], flags, cmd1, cmd2`).
    StandardMessageReceived(StandardMessage),
    /// PLM -> Host (`0x02, 0x51, from[3], to[3], flags, cmd1, cmd2, user_data[14]`).
    ExtendedMessageReceived(ExtendedMessage),
    /// Other valid fixed-length PLM notifications (X10, button event, cleanup status, etc.).
    Other { cmd: u8, payload: Vec<u8> },
}

/// Clean-room binary [`FrameCodec`] for the Insteon 2413S Serial PLM protocol.
///
/// Resynchronizes automatically on `0x02` STX start bytes when confronted with leading
/// noise, unknown command bytes, or truncated frames without panicking or discarding
/// valid trailing frames in the buffer.
#[derive(Debug, Default, Clone)]
pub struct InsteonPlmCodec;

impl InsteonPlmCodec {
    pub fn new() -> Self {
        Self
    }
}

fn parse_ack_byte(byte: u8) -> Option<bool> {
    match byte {
        PLM_ACK => Some(true),
        PLM_NAK => Some(false),
        _ => None,
    }
}

impl FrameCodec for InsteonPlmCodec {
    type Frame = PlmFrame;

    fn decode(&mut self, src: &mut BytesMut) -> SdkResult<Option<Self::Frame>> {
        loop {
            // Skip leading noise bytes until STX (0x02).
            let Some(stx_pos) = src.iter().position(|&b| b == STX) else {
                src.clear();
                return Ok(None);
            };
            if stx_pos > 0 {
                src.advance(stx_pos);
            }
            if src.len() < 2 {
                return Ok(None);
            }

            let cmd = src[1];
            match cmd {
                PLM_CMD_GET_IM_INFO => {
                    if src.len() < 9 {
                        return Ok(None);
                    }
                    let Some(ack) = parse_ack_byte(src[8]) else {
                        // Truncated or corrupted 0x60 frame; drop bogus STX and resync.
                        src.advance(1);
                        continue;
                    };
                    let frame = PlmFrame::GetImInfoResponse {
                        address: InsteonAddress([src[2], src[3], src[4]]),
                        devcat: src[5],
                        subcat: src[6],
                        firmware: src[7],
                        ack,
                    };
                    src.advance(9);
                    return Ok(Some(frame));
                }
                PLM_CMD_GET_FIRST_ALL_LINK_RECORD => {
                    if src.len() < 3 {
                        return Ok(None);
                    }
                    let Some(ack) = parse_ack_byte(src[2]) else {
                        src.advance(1);
                        continue;
                    };
                    src.advance(3);
                    return Ok(Some(PlmFrame::GetFirstAllLinkRecordResponse { ack }));
                }
                PLM_CMD_GET_NEXT_ALL_LINK_RECORD => {
                    if src.len() < 3 {
                        return Ok(None);
                    }
                    let Some(ack) = parse_ack_byte(src[2]) else {
                        src.advance(1);
                        continue;
                    };
                    src.advance(3);
                    return Ok(Some(PlmFrame::GetNextAllLinkRecordResponse { ack }));
                }
                PLM_CMD_ALL_LINK_RECORD_RESPONSE => {
                    if src.len() < 10 {
                        return Ok(None);
                    }
                    let rec = AllLinkRecord {
                        record_flags: src[2],
                        group: src[3],
                        address: InsteonAddress([src[4], src[5], src[6]]),
                        link_data: [src[7], src[8], src[9]],
                    };
                    src.advance(10);
                    return Ok(Some(PlmFrame::AllLinkRecordResponse(rec)));
                }
                PLM_CMD_SEND_INSTEON_MESSAGE => {
                    if src.len() < 6 {
                        return Ok(None);
                    }
                    let flags = MessageFlags(src[5]);
                    if !flags.is_valid_send() {
                        src.advance(1);
                        continue;
                    }
                    if flags.is_extended() {
                        if src.len() < 23 {
                            return Ok(None);
                        }
                        let Some(ack) = parse_ack_byte(src[22]) else {
                            src.advance(1);
                            continue;
                        };
                        let mut user_data = [0u8; 14];
                        user_data.copy_from_slice(&src[8..22]);
                        let frame = PlmFrame::SendExtendedMessageAck {
                            to: InsteonAddress([src[2], src[3], src[4]]),
                            flags,
                            cmd1: src[6],
                            cmd2: src[7],
                            user_data,
                            ack,
                        };
                        src.advance(23);
                        return Ok(Some(frame));
                    } else {
                        if src.len() < 9 {
                            return Ok(None);
                        }
                        let Some(ack) = parse_ack_byte(src[8]) else {
                            src.advance(1);
                            continue;
                        };
                        let frame = PlmFrame::SendStandardMessageAck {
                            to: InsteonAddress([src[2], src[3], src[4]]),
                            flags,
                            cmd1: src[6],
                            cmd2: src[7],
                            ack,
                        };
                        src.advance(9);
                        return Ok(Some(frame));
                    }
                }
                PLM_CMD_STANDARD_RECEIVED => {
                    if src.len() < 11 {
                        return Ok(None);
                    }
                    let flags = MessageFlags(src[8]);
                    if !flags.is_valid_received(false) {
                        src.advance(1);
                        continue;
                    }
                    let msg = StandardMessage {
                        from: InsteonAddress([src[2], src[3], src[4]]),
                        to: InsteonAddress([src[5], src[6], src[7]]),
                        flags,
                        cmd1: src[9],
                        cmd2: src[10],
                    };
                    src.advance(11);
                    return Ok(Some(PlmFrame::StandardMessageReceived(msg)));
                }
                PLM_CMD_EXTENDED_RECEIVED => {
                    if src.len() < 25 {
                        return Ok(None);
                    }
                    let flags = MessageFlags(src[8]);
                    if !flags.is_valid_received(true) {
                        src.advance(1);
                        continue;
                    }
                    let mut user_data = [0u8; 14];
                    user_data.copy_from_slice(&src[11..25]);
                    let msg = ExtendedMessage {
                        from: InsteonAddress([src[2], src[3], src[4]]),
                        to: InsteonAddress([src[5], src[6], src[7]]),
                        flags,
                        cmd1: src[9],
                        cmd2: src[10],
                        user_data,
                    };
                    src.advance(25);
                    return Ok(Some(PlmFrame::ExtendedMessageReceived(msg)));
                }
                // Secondary fixed-length PLM notifications so real modems never stall resync.
                PLM_CMD_X10_RECEIVED => {
                    if src.len() < 4 {
                        return Ok(None);
                    }
                    let payload = src[2..4].to_vec();
                    src.advance(4);
                    return Ok(Some(PlmFrame::Other { cmd, payload }));
                }
                PLM_CMD_ALL_LINKING_COMPLETED => {
                    if src.len() < 10 {
                        return Ok(None);
                    }
                    let payload = src[2..10].to_vec();
                    src.advance(10);
                    return Ok(Some(PlmFrame::Other { cmd, payload }));
                }
                PLM_CMD_BUTTON_EVENT | PLM_CMD_ALL_LINK_CLEANUP_STATUS => {
                    if src.len() < 3 {
                        return Ok(None);
                    }
                    let payload = src[2..3].to_vec();
                    src.advance(3);
                    return Ok(Some(PlmFrame::Other { cmd, payload }));
                }
                PLM_CMD_USER_RESET => {
                    src.advance(2);
                    return Ok(Some(PlmFrame::Other {
                        cmd,
                        payload: Vec::new(),
                    }));
                }
                PLM_CMD_ALL_LINK_CLEANUP_FAILURE => {
                    if src.len() < 7 {
                        return Ok(None);
                    }
                    let payload = src[2..7].to_vec();
                    src.advance(7);
                    return Ok(Some(PlmFrame::Other { cmd, payload }));
                }
                _ => {
                    // Unrecognized command byte after STX; discard STX and scan for next 0x02.
                    src.advance(1);
                }
            }
        }
    }

    fn encode(&mut self, frame: &Self::Frame, dst: &mut BytesMut) -> SdkResult<()> {
        match frame {
            PlmFrame::GetImInfoRequest => {
                dst.put_u8(STX);
                dst.put_u8(PLM_CMD_GET_IM_INFO);
                Ok(())
            }
            PlmFrame::GetFirstAllLinkRecordRequest => {
                dst.put_u8(STX);
                dst.put_u8(PLM_CMD_GET_FIRST_ALL_LINK_RECORD);
                Ok(())
            }
            PlmFrame::GetNextAllLinkRecordRequest => {
                dst.put_u8(STX);
                dst.put_u8(PLM_CMD_GET_NEXT_ALL_LINK_RECORD);
                Ok(())
            }
            PlmFrame::SendStandardMessage {
                to,
                flags,
                cmd1,
                cmd2,
            } => {
                dst.put_u8(STX);
                dst.put_u8(PLM_CMD_SEND_INSTEON_MESSAGE);
                dst.put_slice(to.as_bytes());
                dst.put_u8(flags.0 & !0x10);
                dst.put_u8(*cmd1);
                dst.put_u8(*cmd2);
                Ok(())
            }
            PlmFrame::SendExtendedMessage {
                to,
                flags,
                cmd1,
                cmd2,
                user_data,
            } => {
                dst.put_u8(STX);
                dst.put_u8(PLM_CMD_SEND_INSTEON_MESSAGE);
                dst.put_slice(to.as_bytes());
                dst.put_u8(flags.0 | 0x10);
                dst.put_u8(*cmd1);
                dst.put_u8(*cmd2);
                dst.put_slice(user_data);
                Ok(())
            }
            _ => Err(SdkError::Protocol(
                "cannot encode inbound-only PLM frame".to_string(),
            )),
        }
    }
}

/// Converts a normalized Wrath `brightness@1` level (`0.0..=1.0`) to an Insteon byte (`0..=255`).
pub fn brightness_to_insteon(level: f64) -> u8 {
    encode_level(UnitFloat::clamped(if level.is_finite() {
        level
    } else {
        0.0
    }))
}

pub(crate) fn encode_level(level: UnitFloat) -> u8 {
    (level.as_f64() * f64::from(u8::MAX)).round() as u8
}

/// Converts an Insteon dimmer byte to a normalized Wrath brightness.
pub fn insteon_to_brightness(raw: u8) -> f64 {
    decode_level(raw).as_f64()
}

pub(crate) fn decode_level(raw: u8) -> UnitFloat {
    UnitFloat::clamped(f64::from(raw) / f64::from(u8::MAX))
}

/// Converts degrees Celsius to Insteon thermostat 0.5°F raw byte (`0..=255`).
pub fn celsius_to_insteon_half_f(celsius: f64) -> u8 {
    let fahrenheit = celsius * 9.0 / 5.0 + 32.0;
    let clamped = if fahrenheit.is_finite() {
        (fahrenheit * 2.0).round().clamp(0.0, 255.0)
    } else {
        0.0
    };
    clamped as u8
}

/// Converts an Insteon thermostat 0.5°F raw byte (`0..=255`) to degrees Celsius.
pub fn insteon_half_f_to_celsius(raw: u8) -> f64 {
    let fahrenheit = f64::from(raw) / 2.0;
    (fahrenheit - 32.0) * 5.0 / 9.0
}

/// Computes the standard Insteon I2CS extended-message checksum byte (`D14`).
pub fn compute_i2cs_checksum(cmd1: u8, cmd2: u8, data: &[u8; 13]) -> u8 {
    let sum = data
        .iter()
        .fold(cmd1.wrapping_add(cmd2), |acc, &b| acc.wrapping_add(b));
    (!sum).wrapping_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_dimmer_byte_round_trips_without_percent_quantization() {
        for raw in 0..=u8::MAX {
            assert_eq!(encode_level(decode_level(raw)), raw);
        }
        assert_eq!(brightness_to_insteon(0.5), 128);
        assert_eq!(brightness_to_insteon(f64::NAN), 0);
    }
}
