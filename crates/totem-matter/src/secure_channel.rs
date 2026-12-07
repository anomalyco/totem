//! Secure Channel protocol payloads (Matter Core Specification 4.11 and 4.14): opcodes,
//! session parameters, and the first PASE exchange (`PBKDFParamRequest` and
//! `PBKDFParamResponse`).
//!
//! Each payload is one anonymous TLV structure with context-tagged members. Decoding parses
//! the TLV once and checks every member's type and range, so a decoded value is ready to use.

use crate::ids::{IdError, SecureSessionId};
use crate::mrp::{ActiveThreshold, MrpInterval};
use crate::tlv::{TlvElement, TlvError, TlvStructure, TlvTag, TlvValue};

/// Secure Channel opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecureChannelOpcode {
    /// Message counter synchronisation request.
    MsgCounterSyncReq,
    /// Message counter synchronisation response.
    MsgCounterSyncRsp,
    /// MRP standalone acknowledgement.
    StandaloneAck,
    /// PASE: parameters request.
    PbkdfParamRequest,
    /// PASE: parameters response.
    PbkdfParamResponse,
    /// PASE: first SPAKE2+ message.
    PasePake1,
    /// PASE: second SPAKE2+ message.
    PasePake2,
    /// PASE: third SPAKE2+ message.
    PasePake3,
    /// CASE: Sigma1.
    CaseSigma1,
    /// CASE: Sigma2.
    CaseSigma2,
    /// CASE: Sigma3.
    CaseSigma3,
    /// CASE: Sigma2 for session resumption.
    CaseSigma2Resume,
    /// Status report.
    StatusReport,
    /// ICD check-in.
    IcdCheckIn,
}

impl SecureChannelOpcode {
    /// The opcode byte.
    pub const fn byte(self) -> u8 {
        match self {
            SecureChannelOpcode::MsgCounterSyncReq => 0x00,
            SecureChannelOpcode::MsgCounterSyncRsp => 0x01,
            SecureChannelOpcode::StandaloneAck => 0x10,
            SecureChannelOpcode::PbkdfParamRequest => 0x20,
            SecureChannelOpcode::PbkdfParamResponse => 0x21,
            SecureChannelOpcode::PasePake1 => 0x22,
            SecureChannelOpcode::PasePake2 => 0x23,
            SecureChannelOpcode::PasePake3 => 0x24,
            SecureChannelOpcode::CaseSigma1 => 0x30,
            SecureChannelOpcode::CaseSigma2 => 0x31,
            SecureChannelOpcode::CaseSigma3 => 0x32,
            SecureChannelOpcode::CaseSigma2Resume => 0x33,
            SecureChannelOpcode::StatusReport => 0x40,
            SecureChannelOpcode::IcdCheckIn => 0x50,
        }
    }

    /// The opcode for a byte, if it is a known Secure Channel opcode.
    pub const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0x00 => SecureChannelOpcode::MsgCounterSyncReq,
            0x01 => SecureChannelOpcode::MsgCounterSyncRsp,
            0x10 => SecureChannelOpcode::StandaloneAck,
            0x20 => SecureChannelOpcode::PbkdfParamRequest,
            0x21 => SecureChannelOpcode::PbkdfParamResponse,
            0x22 => SecureChannelOpcode::PasePake1,
            0x23 => SecureChannelOpcode::PasePake2,
            0x24 => SecureChannelOpcode::PasePake3,
            0x30 => SecureChannelOpcode::CaseSigma1,
            0x31 => SecureChannelOpcode::CaseSigma2,
            0x32 => SecureChannelOpcode::CaseSigma3,
            0x33 => SecureChannelOpcode::CaseSigma2Resume,
            0x40 => SecureChannelOpcode::StatusReport,
            0x50 => SecureChannelOpcode::IcdCheckIn,
            _ => return None,
        })
    }
}

/// Why a Secure Channel payload is malformed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PayloadError {
    /// The payload is not valid TLV.
    #[error(transparent)]
    Tlv(#[from] TlvError),
    /// The payload is not a structure.
    #[error("payload is not a TLV structure")]
    NotAStructure,
    /// A required member is missing.
    #[error("required member {0} is missing")]
    MissingField(u8),
    /// A member has the wrong type or is out of range.
    #[error("member {0} has the wrong type or is out of range")]
    InvalidField(u8),
    /// A session id of zero where a secure session id is required.
    #[error(transparent)]
    Id(#[from] IdError),
}

/// A 32-byte random value.
pub type Random32 = [u8; 32];

fn structure_of(bytes: &[u8]) -> Result<TlvStructure, PayloadError> {
    match TlvElement::decode(bytes)?.value {
        TlvValue::Structure(s) => Ok(s),
        _ => Err(PayloadError::NotAStructure),
    }
}

fn required(s: &TlvStructure, tag: u8) -> Result<&TlvValue, PayloadError> {
    s.context(tag).ok_or(PayloadError::MissingField(tag))
}

fn uint<T: TryFrom<u64>>(value: &TlvValue, tag: u8) -> Result<T, PayloadError> {
    value
        .as_u64()
        .and_then(|v| T::try_from(v).ok())
        .ok_or(PayloadError::InvalidField(tag))
}

fn optional_uint<T: TryFrom<u64>>(s: &TlvStructure, tag: u8) -> Result<Option<T>, PayloadError> {
    s.context(tag).map(|v| uint(v, tag)).transpose()
}

fn random32(value: &TlvValue, tag: u8) -> Result<Random32, PayloadError> {
    value
        .as_bytes()
        .and_then(|b| Random32::try_from(b).ok())
        .ok_or(PayloadError::InvalidField(tag))
}

fn finish(structure: Result<TlvStructure, TlvError>) -> Vec<u8> {
    // Every builder below pushes distinct context tags, so `structure` is always `Ok`; an
    // `Err` would only drop the payload to an empty structure rather than panic.
    TlvElement::anonymous(TlvValue::Structure(structure.unwrap_or_default())).to_bytes()
}

/// Session parameters a node advertises during session establishment (section 4.12.8 and
/// `session-parameter-struct`). Every member is optional so unknown or older peers parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionParameters {
    /// `SESSION_IDLE_INTERVAL`.
    pub idle_interval: Option<MrpInterval>,
    /// `SESSION_ACTIVE_INTERVAL`.
    pub active_interval: Option<MrpInterval>,
    /// `SESSION_ACTIVE_THRESHOLD`.
    pub active_threshold: Option<ActiveThreshold>,
    /// Data model revision.
    pub data_model_revision: Option<u16>,
    /// Interaction model revision.
    pub interaction_model_revision: Option<u16>,
    /// Specification version.
    pub specification_version: Option<u32>,
    /// Maximum paths per invoke.
    pub max_paths_per_invoke: Option<u16>,
}

impl SessionParameters {
    pub(crate) fn from_structure(s: &TlvStructure) -> Result<Self, PayloadError> {
        let idle = optional_uint::<u32>(s, 1)?
            .map(|v| MrpInterval::from_millis(v).ok_or(PayloadError::InvalidField(1)))
            .transpose()?;
        let active = optional_uint::<u32>(s, 2)?
            .map(|v| MrpInterval::from_millis(v).ok_or(PayloadError::InvalidField(2)))
            .transpose()?;
        Ok(SessionParameters {
            idle_interval: idle,
            active_interval: active,
            active_threshold: optional_uint::<u16>(s, 3)?.map(ActiveThreshold::from_millis),
            data_model_revision: optional_uint(s, 4)?,
            interaction_model_revision: optional_uint(s, 5)?,
            specification_version: optional_uint(s, 6)?,
            max_paths_per_invoke: optional_uint(s, 7)?,
        })
    }

    pub(crate) fn to_structure(self) -> Result<TlvStructure, TlvError> {
        let mut s = TlvStructure::new();
        let fields: [(u8, Option<u64>); 7] = [
            (1, self.idle_interval.map(|v| u64::from(v.as_millis()))),
            (2, self.active_interval.map(|v| u64::from(v.as_millis()))),
            (3, self.active_threshold.map(|v| u64::from(v.as_millis()))),
            (4, self.data_model_revision.map(u64::from)),
            (5, self.interaction_model_revision.map(u64::from)),
            (6, self.specification_version.map(u64::from)),
            (7, self.max_paths_per_invoke.map(u64::from)),
        ];
        for (tag, value) in fields {
            if let Some(v) = value {
                s.push(TlvTag::Context(tag), TlvValue::UInt(v))?;
            }
        }
        Ok(s)
    }
}

pub(crate) fn optional_session_parameters(
    s: &TlvStructure,
    tag: u8,
) -> Result<Option<SessionParameters>, PayloadError> {
    s.context(tag)
        .map(|v| {
            v.as_structure()
                .ok_or(PayloadError::InvalidField(tag))
                .and_then(SessionParameters::from_structure)
        })
        .transpose()
}

/// `PBKDFParamRequest`, sent by the PASE initiator (commissioner).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbkdfParamRequest {
    /// `initiatorRandom`, 32 bytes.
    pub initiator_random: Random32,
    /// The session id the initiator allocated for the PASE session.
    pub initiator_session_id: SecureSessionId,
    /// `passcodeId`: 0 for the default commissioning passcode.
    pub passcode_id: u16,
    /// True when the initiator already knows the PBKDF parameters (from a QR extension).
    pub has_pbkdf_parameters: bool,
    /// The initiator's MRP parameters.
    pub session_parameters: Option<SessionParameters>,
}

impl PbkdfParamRequest {
    /// Parses the TLV payload.
    pub fn decode(payload: &[u8]) -> Result<Self, PayloadError> {
        let s = structure_of(payload)?;
        Ok(PbkdfParamRequest {
            initiator_random: random32(required(&s, 1)?, 1)?,
            initiator_session_id: SecureSessionId::new(uint(required(&s, 2)?, 2)?)?,
            passcode_id: uint(required(&s, 3)?, 3)?,
            has_pbkdf_parameters: required(&s, 4)?
                .as_bool()
                .ok_or(PayloadError::InvalidField(4))?,
            session_parameters: optional_session_parameters(&s, 5)?,
        })
    }

    /// Encodes the TLV payload.
    pub fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new()
                .with_context(1, TlvValue::Bytes(self.initiator_random.to_vec()))?
                .with_context(
                    2,
                    TlvValue::UInt(u64::from(self.initiator_session_id.get())),
                )?
                .with_context(3, TlvValue::UInt(u64::from(self.passcode_id)))?
                .with_context(4, TlvValue::Bool(self.has_pbkdf_parameters))?;
            if let Some(params) = self.session_parameters {
                s.push(
                    TlvTag::Context(5),
                    TlvValue::Structure(params.to_structure()?),
                )?;
            }
            Ok(s)
        };
        finish(build())
    }
}

/// PBKDF2 iteration count, `1_000..=100_000` as the specification bounds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pbkdf2Iterations(u32);

impl Pbkdf2Iterations {
    /// The smallest accepted count.
    pub const MIN: u32 = 1_000;
    /// The largest accepted count.
    pub const MAX: u32 = 100_000;

    /// Parses an iteration count.
    pub const fn new(raw: u32) -> Option<Self> {
        if raw >= Self::MIN && raw <= Self::MAX {
            Some(Pbkdf2Iterations(raw))
        } else {
            None
        }
    }

    /// The count.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// PBKDF2 salt, 16 to 32 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pbkdf2Salt(Vec<u8>);

impl Pbkdf2Salt {
    /// Parses a salt.
    pub fn new(bytes: &[u8]) -> Option<Self> {
        (16..=32)
            .contains(&bytes.len())
            .then(|| Pbkdf2Salt(bytes.to_vec()))
    }

    /// The salt bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// `Crypto_PBKDFParameterSet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbkdfParameters {
    /// Iterations.
    pub iterations: Pbkdf2Iterations,
    /// Salt.
    pub salt: Pbkdf2Salt,
}

/// `PBKDFParamResponse`, sent by the PASE responder (the device).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbkdfParamResponse {
    /// The initiator's random, echoed.
    pub initiator_random: Random32,
    /// `responderRandom`, 32 bytes.
    pub responder_random: Random32,
    /// The session id the responder allocated.
    pub responder_session_id: SecureSessionId,
    /// PBKDF parameters, absent when the request said the initiator has them.
    pub pbkdf_parameters: Option<PbkdfParameters>,
    /// The responder's MRP parameters.
    pub session_parameters: Option<SessionParameters>,
}

impl PbkdfParamResponse {
    /// Parses the TLV payload.
    pub fn decode(payload: &[u8]) -> Result<Self, PayloadError> {
        let s = structure_of(payload)?;
        let pbkdf_parameters = s
            .context(4)
            .map(|v| -> Result<PbkdfParameters, PayloadError> {
                let p = v.as_structure().ok_or(PayloadError::InvalidField(4))?;
                let iterations = p
                    .context(1)
                    .and_then(TlvValue::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .and_then(Pbkdf2Iterations::new)
                    .ok_or(PayloadError::InvalidField(4))?;
                let salt = p
                    .context(2)
                    .and_then(TlvValue::as_bytes)
                    .and_then(Pbkdf2Salt::new)
                    .ok_or(PayloadError::InvalidField(4))?;
                Ok(PbkdfParameters { iterations, salt })
            })
            .transpose()?;
        Ok(PbkdfParamResponse {
            initiator_random: random32(required(&s, 1)?, 1)?,
            responder_random: random32(required(&s, 2)?, 2)?,
            responder_session_id: SecureSessionId::new(uint(required(&s, 3)?, 3)?)?,
            pbkdf_parameters,
            session_parameters: optional_session_parameters(&s, 5)?,
        })
    }

    /// Encodes the TLV payload.
    pub fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new()
                .with_context(1, TlvValue::Bytes(self.initiator_random.to_vec()))?
                .with_context(2, TlvValue::Bytes(self.responder_random.to_vec()))?
                .with_context(
                    3,
                    TlvValue::UInt(u64::from(self.responder_session_id.get())),
                )?;
            if let Some(p) = &self.pbkdf_parameters {
                let params = TlvStructure::new()
                    .with_context(1, TlvValue::UInt(u64::from(p.iterations.get())))?
                    .with_context(2, TlvValue::Bytes(p.salt.as_bytes().to_vec()))?;
                s.push(TlvTag::Context(4), TlvValue::Structure(params))?;
            }
            if let Some(params) = self.session_parameters {
                s.push(
                    TlvTag::Context(5),
                    TlvValue::Structure(params.to_structure()?),
                )?;
            }
            Ok(s)
        };
        finish(build())
    }
}
