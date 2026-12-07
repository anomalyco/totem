//! Status reports (Matter Core Specification Appendix D): the binary message that ends a
//! PASE or CASE handshake, successfully or not.
//!
//! ```text
//! general_code(2, LE) protocol_id(4, LE: vendor << 16 | protocol) protocol_code(2, LE) [data]
//! ```

use crate::ids::VendorId;
use crate::message::ProtocolId;
use crate::wire::Reader;

/// Why bytes are not a status report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StatusReportError {
    /// Shorter than the eight fixed bytes.
    #[error("status report shorter than 8 bytes")]
    Truncated,
}

/// A general status code (Appendix D.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GeneralCode(u16);

impl GeneralCode {
    /// Operation completed.
    pub const SUCCESS: GeneralCode = GeneralCode(0);
    /// Generic failure.
    pub const FAILURE: GeneralCode = GeneralCode(1);
    /// A precondition was not met.
    pub const BAD_PRECONDITION: GeneralCode = GeneralCode(2);
    /// A value was out of range.
    pub const OUT_OF_RANGE: GeneralCode = GeneralCode(3);
    /// The request was malformed.
    pub const BAD_REQUEST: GeneralCode = GeneralCode(4);
    /// Not supported.
    pub const UNSUPPORTED: GeneralCode = GeneralCode(5);
    /// An unexpected message.
    pub const UNEXPECTED: GeneralCode = GeneralCode(6);
    /// Out of resources.
    pub const RESOURCE_EXHAUSTED: GeneralCode = GeneralCode(7);
    /// Busy; try later.
    pub const BUSY: GeneralCode = GeneralCode(8);

    /// Wraps a raw code.
    pub const fn new(raw: u16) -> Self {
        GeneralCode(raw)
    }

    /// The raw code.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Secure Channel protocol status codes (section 4.11.1.3).
pub mod secure_channel_code {
    /// The session was established.
    pub const SESSION_ESTABLISHMENT_SUCCESS: u16 = 0x0000;
    /// No shared trust roots (CASE).
    pub const NO_SHARED_TRUST_ROOTS: u16 = 0x0001;
    /// A parameter was invalid (also the answer to a failed PASE or CASE confirmation).
    pub const INVALID_PARAMETER: u16 = 0x0002;
    /// The sender is closing the session.
    pub const CLOSE_SESSION: u16 = 0x0003;
    /// The responder is busy.
    pub const BUSY: u16 = 0x0004;
}

/// A status report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReport {
    /// The general code.
    pub general: GeneralCode,
    /// The protocol the protocol code belongs to.
    pub protocol: ProtocolId,
    /// The protocol-specific code.
    pub protocol_code: u16,
    /// Optional protocol-specific data.
    pub data: Vec<u8>,
}

impl StatusReport {
    /// The report that ends a successful PASE or CASE handshake.
    pub fn session_establishment_success() -> Self {
        StatusReport {
            general: GeneralCode::SUCCESS,
            protocol: ProtocolId::SECURE_CHANNEL,
            protocol_code: secure_channel_code::SESSION_ESTABLISHMENT_SUCCESS,
            data: Vec::new(),
        }
    }

    /// The report a handshake fails with when a confirmation or parameter is wrong.
    pub fn invalid_parameter() -> Self {
        StatusReport {
            general: GeneralCode::FAILURE,
            protocol: ProtocolId::SECURE_CHANNEL,
            protocol_code: secure_channel_code::INVALID_PARAMETER,
            data: Vec::new(),
        }
    }

    /// True for the Secure Channel "session establishment success" report.
    pub fn is_session_establishment_success(&self) -> bool {
        self.general == GeneralCode::SUCCESS
            && self.protocol == ProtocolId::SECURE_CHANNEL
            && self.protocol_code == secure_channel_code::SESSION_ESTABLISHMENT_SUCCESS
    }

    /// Parses a status report.
    pub fn decode(bytes: &[u8]) -> Result<Self, StatusReportError> {
        let mut r = Reader::new(bytes);
        let general = GeneralCode(r.u16_le().ok_or(StatusReportError::Truncated)?);
        let protocol_raw = r.u32_le().ok_or(StatusReportError::Truncated)?;
        let protocol_code = r.u16_le().ok_or(StatusReportError::Truncated)?;
        let vendor = u16::try_from(protocol_raw.wrapping_shr(16)).unwrap_or(0);
        let id = u16::try_from(protocol_raw & 0xFFFF).unwrap_or(0);
        let protocol = ProtocolId {
            vendor: (vendor != 0).then_some(VendorId::new(vendor)),
            id,
        };
        Ok(StatusReport {
            general,
            protocol,
            protocol_code,
            data: r.rest().to_vec(),
        })
    }

    /// Encodes the report.
    pub fn encode(&self) -> Vec<u8> {
        let vendor = self.protocol.vendor.map_or(0, VendorId::get);
        let protocol_raw = u32::from(vendor).wrapping_shl(16) | u32::from(self.protocol.id);
        let mut out = Vec::with_capacity(8usize.saturating_add(self.data.len()));
        out.extend_from_slice(&self.general.get().to_le_bytes());
        out.extend_from_slice(&protocol_raw.to_le_bytes());
        out.extend_from_slice(&self.protocol_code.to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }
}
