//! Pure Modbus TCP framing: the MBAP header and Function Code `0x03` (Read Holding Registers).
//!
//! Everything here is a total function of its arguments. There is no socket, no clock and no
//! transaction counter hidden in a global: the transaction id is a value the caller supplies, so a
//! recorded exchange replays to exactly the same bytes.
//!
//! ```text
//!   request  : (transaction id, unit id, start, quantity) -> bytes
//!   response : bytes -> (transaction id, unit id, [u16])
//! ```
//!
//! # Wire format
//!
//! A Modbus TCP ADU is a 7-byte MBAP header followed by a PDU
//! (<https://www.modbus.org/docs/Modbus_Messaging_Implementation_Guide_V1_0b.pdf>):
//!
//! | Offset | Field | Width | Notes |
//! | --- | --- | --- | --- |
//! | 0 | transaction id | 2 | echoed by the server, big-endian |
//! | 2 | protocol id | 2 | always `0x0000` for Modbus |
//! | 4 | length | 2 | unit id **plus** PDU, in bytes |
//! | 6 | unit id | 1 | `1..=247` for a addressed read |
//! | 7 | function code | 1 | `0x03` for Read Holding Registers |
//! | 8 | data | … | `start`+`quantity` on a request, byte count + registers on a reply |
//!
//! A server that refuses a request answers with the function code OR-ed with `0x80` followed by a
//! one-byte exception code; this module surfaces that as [`ModbusError::Exception`] rather than
//! as a short read.
//!
//! # Sources
//!
//! - Modbus Messaging on TCP/IP Implementation Guide v1.0b (MBAP header, function codes,
//!   exception responses): <https://www.modbus.org/docs/Modbus_Messaging_Implementation_Guide_V1_0b.pdf>
//! - MODBUS Application Protocol Specification v1.1b3, §6.3 (Read Holding Registers, 125-register
//!   ceiling): <https://www.modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf>

use std::fmt;

/// Bytes in an MBAP header: transaction id, protocol id, length and unit id.
pub const MBAP_HEADER_LEN: usize = 7;

/// The only protocol id Modbus TCP defines.
pub const PROTOCOL_ID_MODBUS: u16 = 0;

/// Function code `0x03`: Read Holding Registers.
pub const FUNCTION_READ_HOLDING_REGISTERS: u8 = 0x03;

/// Bit set on a function code when the server answers with an exception.
pub const EXCEPTION_MASK: u8 = 0x80;

/// Largest register count a single `0x03` request may ask for.
pub const MAX_READ_REGISTERS: u16 = 125;

/// Largest unit id a addressed Modbus device may carry.
pub const MAX_UNIT_ID: u8 = 247;

/// Largest PDU, in bytes.
pub const MAX_PDU_BYTES: usize = 253;

/// Largest ADU, in bytes: the header plus the largest PDU.
pub const MAX_ADU_BYTES: usize = MBAP_HEADER_LEN - 1 + MAX_PDU_BYTES;

/// Everything that can go wrong building or reading a Modbus TCP frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModbusError {
    /// Fewer bytes arrived than the frame needs.
    Incomplete {
        /// Bytes the frame needs.
        needed: usize,
        /// Bytes that arrived.
        actual: usize,
    },
    /// The frame was larger than [`MAX_ADU_BYTES`].
    TooLarge {
        /// Bytes that arrived.
        actual: usize,
    },
    /// The protocol id was not `0`.
    BadProtocolId {
        /// The value the frame carried.
        protocol_id: u16,
    },
    /// The MBAP length field did not agree with the frame that arrived.
    LengthMismatch {
        /// Bytes the header declared.
        declared: usize,
        /// Bytes that arrived after the header.
        actual: usize,
    },
    /// The MBAP length field was outside the range a Modbus ADU can carry.
    BadLength {
        /// The value the frame carried.
        length: u16,
    },
    /// The unit id was `0` (broadcast) or above [`MAX_UNIT_ID`].
    BadUnitId {
        /// The value the frame carried.
        unit_id: u8,
    },
    /// The reply echoed a different transaction id than the request carried.
    TransactionMismatch {
        /// The id the request carried.
        expected: u16,
        /// The id the reply carried.
        actual: u16,
    },
    /// The reply came from a different unit than the request addressed.
    UnitMismatch {
        /// The unit the request addressed.
        expected: u8,
        /// The unit the reply carried.
        actual: u8,
    },
    /// The function code was not one this module implements.
    UnsupportedFunction {
        /// The function code the frame carried.
        function: u8,
    },
    /// The server refused the request.
    Exception {
        /// The function code that was refused, without the exception bit.
        function: u8,
        /// The Modbus exception code.
        code: u8,
    },
    /// The reply's byte count did not match the registers that followed it.
    BadByteCount {
        /// The byte count the reply declared.
        declared: usize,
        /// The bytes that followed it.
        actual: usize,
    },
    /// A requested register count was `0` or above [`MAX_READ_REGISTERS`].
    BadQuantity {
        /// The requested count.
        quantity: u16,
    },
}

impl fmt::Display for ModbusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete { needed, actual } => {
                write!(f, "frame needs {needed} bytes but {actual} arrived")
            }
            Self::TooLarge { actual } => {
                write!(
                    f,
                    "frame of {actual} bytes exceeds the {MAX_ADU_BYTES}-byte ADU cap"
                )
            }
            Self::BadProtocolId { protocol_id } => {
                write!(f, "protocol id {protocol_id} is not Modbus (0)")
            }
            Self::LengthMismatch { declared, actual } => write!(
                f,
                "MBAP length declared {declared} bytes but {actual} followed the header"
            ),
            Self::BadLength { length } => {
                write!(f, "MBAP length {length} is outside a Modbus ADU")
            }
            Self::BadUnitId { unit_id } => {
                write!(f, "unit id {unit_id} is not an addressed device id")
            }
            Self::TransactionMismatch { expected, actual } => write!(
                f,
                "reply echoed transaction id {actual} but the request used {expected}"
            ),
            Self::UnitMismatch { expected, actual } => write!(
                f,
                "reply came from unit {actual} but the request addressed unit {expected}"
            ),
            Self::UnsupportedFunction { function } => {
                write!(f, "function code 0x{function:02x} is not implemented")
            }
            Self::Exception { function, code } => write!(
                f,
                "server refused function 0x{function:02x} with exception 0x{code:02x}"
            ),
            Self::BadByteCount { declared, actual } => write!(
                f,
                "reply declared {declared} register bytes but {actual} followed"
            ),
            Self::BadQuantity { quantity } => write!(
                f,
                "a read must ask for 1..={MAX_READ_REGISTERS} registers, not {quantity}"
            ),
        }
    }
}

impl std::error::Error for ModbusError {}

/// A decoded MBAP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbapHeader {
    /// Echoed by the server so a reply can be correlated with its request.
    pub transaction_id: u16,
    /// Always [`PROTOCOL_ID_MODBUS`] for a valid frame.
    pub protocol_id: u16,
    /// Unit id plus PDU, in bytes.
    pub length: u16,
    /// The addressed device.
    pub unit_id: u8,
}

impl MbapHeader {
    /// Total bytes this header declares for the whole ADU.
    #[must_use]
    pub fn adu_len(&self) -> usize {
        (MBAP_HEADER_LEN - 1) + usize::from(self.length)
    }
}

/// A decoded Read Holding Registers reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadRegistersResponse {
    /// The transaction id the reply echoed.
    pub transaction_id: u16,
    /// The unit that answered.
    pub unit_id: u8,
    /// The registers, in wire order, already combined from big-endian byte pairs.
    pub registers: Vec<u16>,
}

/// Builds a Read Holding Registers request ADU.
///
/// # Errors
///
/// [`ModbusError::BadUnitId`] for unit `0` or above [`MAX_UNIT_ID`], and
/// [`ModbusError::BadQuantity`] for a count outside `1..=`[`MAX_READ_REGISTERS`].
pub fn encode_read_holding_registers(
    transaction_id: u16,
    unit_id: u8,
    start: u16,
    quantity: u16,
) -> Result<Vec<u8>, ModbusError> {
    if unit_id == 0 || unit_id > MAX_UNIT_ID {
        return Err(ModbusError::BadUnitId { unit_id });
    }
    if quantity == 0 || quantity > MAX_READ_REGISTERS {
        return Err(ModbusError::BadQuantity { quantity });
    }

    // unit id (1) + function code (1) + start (2) + quantity (2)
    let length: u16 = 6;
    let mut frame = Vec::with_capacity(MBAP_HEADER_LEN + 5);
    frame.extend_from_slice(&transaction_id.to_be_bytes());
    frame.extend_from_slice(&PROTOCOL_ID_MODBUS.to_be_bytes());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.push(unit_id);
    frame.push(FUNCTION_READ_HOLDING_REGISTERS);
    frame.extend_from_slice(&start.to_be_bytes());
    frame.extend_from_slice(&quantity.to_be_bytes());
    Ok(frame)
}

/// Decodes the MBAP header of a frame.
///
/// # Errors
///
/// [`ModbusError::Incomplete`], [`ModbusError::TooLarge`], [`ModbusError::BadProtocolId`],
/// [`ModbusError::BadLength`] or [`ModbusError::BadUnitId`].
pub fn parse_mbap_header(frame: &[u8]) -> Result<MbapHeader, ModbusError> {
    if frame.len() < MBAP_HEADER_LEN {
        return Err(ModbusError::Incomplete {
            needed: MBAP_HEADER_LEN,
            actual: frame.len(),
        });
    }
    if frame.len() > MAX_ADU_BYTES {
        return Err(ModbusError::TooLarge {
            actual: frame.len(),
        });
    }

    let transaction_id = u16::from_be_bytes([frame[0], frame[1]]);
    let protocol_id = u16::from_be_bytes([frame[2], frame[3]]);
    if protocol_id != PROTOCOL_ID_MODBUS {
        return Err(ModbusError::BadProtocolId { protocol_id });
    }
    let length = u16::from_be_bytes([frame[4], frame[5]]);
    // The shortest useful PDU is a one-byte exception, so the length is at least 2 and at most
    // one unit byte plus the largest PDU.
    if length < 2 || usize::from(length) > 1 + MAX_PDU_BYTES {
        return Err(ModbusError::BadLength { length });
    }
    let unit_id = frame[6];
    if unit_id == 0 || unit_id > MAX_UNIT_ID {
        return Err(ModbusError::BadUnitId { unit_id });
    }

    Ok(MbapHeader {
        transaction_id,
        protocol_id,
        length,
        unit_id,
    })
}

/// Decodes a Read Holding Registers reply, checking it against the request it answers.
///
/// # Errors
///
/// Every variant of [`ModbusError`] that a malformed or mismatched reply can produce.
pub fn parse_read_holding_registers_response(
    frame: &[u8],
    transaction_id: u16,
    unit_id: u8,
) -> Result<ReadRegistersResponse, ModbusError> {
    let header = parse_mbap_header(frame)?;
    if header.transaction_id != transaction_id {
        return Err(ModbusError::TransactionMismatch {
            expected: transaction_id,
            actual: header.transaction_id,
        });
    }
    if header.unit_id != unit_id {
        return Err(ModbusError::UnitMismatch {
            expected: unit_id,
            actual: header.unit_id,
        });
    }

    let declared = header.adu_len();
    if frame.len() < declared {
        return Err(ModbusError::Incomplete {
            needed: declared,
            actual: frame.len(),
        });
    }
    let pdu = &frame[MBAP_HEADER_LEN..declared];
    if pdu.len() + 1 != usize::from(header.length) {
        return Err(ModbusError::LengthMismatch {
            declared: usize::from(header.length),
            actual: pdu.len() + 1,
        });
    }

    let function = pdu[0];
    if function & EXCEPTION_MASK != 0 {
        let code = pdu.get(1).copied().unwrap_or(0);
        return Err(ModbusError::Exception {
            function: function & !EXCEPTION_MASK,
            code,
        });
    }
    if function != FUNCTION_READ_HOLDING_REGISTERS {
        return Err(ModbusError::UnsupportedFunction { function });
    }

    let byte_count = usize::from(*pdu.get(1).ok_or(ModbusError::Incomplete {
        needed: MBAP_HEADER_LEN + 2,
        actual: frame.len(),
    })?);
    let payload = &pdu[2..];
    if byte_count != payload.len() || byte_count % 2 != 0 {
        return Err(ModbusError::BadByteCount {
            declared: byte_count,
            actual: payload.len(),
        });
    }

    let (pairs, _) = payload.as_chunks::<2>();
    let registers = pairs
        .iter()
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect();

    Ok(ReadRegistersResponse {
        transaction_id: header.transaction_id,
        unit_id: header.unit_id,
        registers,
    })
}

/// Reads one unsigned 16-bit register, or `None` past the end of the block.
#[must_use]
pub fn u16_at(registers: &[u16], index: usize) -> Option<u16> {
    registers.get(index).copied()
}

/// Reads one signed 16-bit register, or `None` past the end of the block.
#[must_use]
pub fn i16_at(registers: &[u16], index: usize) -> Option<i16> {
    registers.get(index).map(|raw| *raw as i16)
}

/// Reads one unsigned 32-bit value stored high word first, or `None` when either half is missing.
#[must_use]
pub fn u32_at(registers: &[u16], index: usize) -> Option<u32> {
    let high = u16_at(registers, index)?;
    let low = u16_at(registers, index + 1)?;
    Some((u32::from(high) << 16) | u32::from(low))
}

/// Reads one signed 32-bit value stored high word first, or `None` when either half is missing.
#[must_use]
pub fn i32_at(registers: &[u16], index: usize) -> Option<i32> {
    u32_at(registers, index).map(|raw| raw as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_bytes() -> Vec<u8> {
        encode_read_holding_registers(0x1234, 1, 40_000, 2).expect("a valid request")
    }

    #[test]
    fn encodes_a_read_holding_registers_request() {
        assert_eq!(
            request_bytes(),
            vec![0x12, 0x34, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x9C, 0x40, 0x00, 0x02]
        );
    }

    #[test]
    fn refuses_a_broadcast_or_oversized_read() {
        assert_eq!(
            encode_read_holding_registers(1, 0, 0, 1),
            Err(ModbusError::BadUnitId { unit_id: 0 })
        );
        assert_eq!(
            encode_read_holding_registers(1, 248, 0, 1),
            Err(ModbusError::BadUnitId { unit_id: 248 })
        );
        assert_eq!(
            encode_read_holding_registers(1, 1, 0, 0),
            Err(ModbusError::BadQuantity { quantity: 0 })
        );
        assert_eq!(
            encode_read_holding_registers(1, 1, 0, MAX_READ_REGISTERS + 1),
            Err(ModbusError::BadQuantity {
                quantity: MAX_READ_REGISTERS + 1
            })
        );
    }

    #[test]
    fn decodes_a_reply_into_registers() {
        // transaction 0x1234, unit 1, byte count 4, registers 0x5375 0x6E53 ("SunS").
        let frame = vec![
            0x12, 0x34, 0x00, 0x00, 0x00, 0x07, 0x01, 0x03, 0x04, 0x53, 0x75, 0x6E, 0x53,
        ];
        let response = parse_read_holding_registers_response(&frame, 0x1234, 1).expect("a reply");
        assert_eq!(response.transaction_id, 0x1234);
        assert_eq!(response.unit_id, 1);
        assert_eq!(response.registers, vec![0x5375, 0x6E53]);
    }

    #[test]
    fn surfaces_an_exception_instead_of_a_short_read() {
        // Function 0x83 (0x03 | 0x80) with exception 0x02 (illegal data address).
        let frame = vec![0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x01, 0x83, 0x02];
        assert_eq!(
            parse_read_holding_registers_response(&frame, 1, 1),
            Err(ModbusError::Exception {
                function: 0x03,
                code: 0x02
            })
        );
    }

    #[test]
    fn refuses_a_mismatched_or_malformed_reply() {
        let good = vec![
            0x12, 0x34, 0x00, 0x00, 0x00, 0x07, 0x01, 0x03, 0x04, 0x53, 0x75, 0x6E, 0x53,
        ];
        assert_eq!(
            parse_read_holding_registers_response(&good, 0x9999, 1),
            Err(ModbusError::TransactionMismatch {
                expected: 0x9999,
                actual: 0x1234
            })
        );
        assert_eq!(
            parse_read_holding_registers_response(&good, 0x1234, 2),
            Err(ModbusError::UnitMismatch {
                expected: 2,
                actual: 1
            })
        );
        assert_eq!(
            parse_read_holding_registers_response(&good[..6], 0x1234, 1),
            Err(ModbusError::Incomplete {
                needed: MBAP_HEADER_LEN,
                actual: 6
            })
        );
        assert_eq!(
            parse_read_holding_registers_response(&good[..11], 0x1234, 1),
            Err(ModbusError::Incomplete {
                needed: 13,
                actual: 11
            })
        );

        let bad_protocol = vec![
            0x12, 0x34, 0x00, 0x01, 0x00, 0x07, 0x01, 0x03, 0x04, 0, 0, 0, 0,
        ];
        assert_eq!(
            parse_read_holding_registers_response(&bad_protocol, 0x1234, 1),
            Err(ModbusError::BadProtocolId { protocol_id: 1 })
        );

        let bad_count = vec![
            0x12, 0x34, 0x00, 0x00, 0x00, 0x07, 0x01, 0x03, 0x06, 0x53, 0x75, 0x6E, 0x53,
        ];
        assert_eq!(
            parse_read_holding_registers_response(&bad_count, 0x1234, 1),
            Err(ModbusError::BadByteCount {
                declared: 6,
                actual: 4
            })
        );

        let wrong_function = vec![
            0x12, 0x34, 0x00, 0x00, 0x00, 0x07, 0x01, 0x04, 0x04, 0x53, 0x75, 0x6E, 0x53,
        ];
        assert_eq!(
            parse_read_holding_registers_response(&wrong_function, 0x1234, 1),
            Err(ModbusError::UnsupportedFunction { function: 0x04 })
        );

        let oversized = vec![0u8; MAX_ADU_BYTES + 1];
        assert_eq!(
            parse_read_holding_registers_response(&oversized, 0, 1),
            Err(ModbusError::TooLarge {
                actual: MAX_ADU_BYTES + 1
            })
        );
    }

    #[test]
    fn reads_wide_and_signed_registers() {
        let registers = vec![0xFFFF, 0x8000, 0x0001, 0x0002, 0xFFFE, 0x0000];
        assert_eq!(u16_at(&registers, 0), Some(0xFFFF));
        assert_eq!(u16_at(&registers, 99), None);
        assert_eq!(i16_at(&registers, 1), Some(i16::MIN));
        assert_eq!(i16_at(&registers, 0), Some(-1));
        assert_eq!(u32_at(&registers, 2), Some(0x0001_0002));
        assert_eq!(u32_at(&registers, 5), None);
        assert_eq!(i32_at(&registers, 2), Some(0x0001_0002));
        assert_eq!(i32_at(&registers, 4), Some(-131_072));
    }
}
