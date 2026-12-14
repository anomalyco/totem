//! CASE (Matter Core Specification 4.14.2): the certificate-authenticated session a
//! controller opens to a commissioned node, and its one-round-trip resumption.
//!
//! The controller is the CASE initiator. [`CaseInitiator`] is a typestate machine: each
//! state is its own type and each transition consumes it, so a `Sigma3` can only be built
//! from a `Sigma2` that decrypted, chained to our root and verified:
//!
//! ```text
//! CaseInitiator --start--> AwaitSigma2 --Sigma2--> AwaitStatus --StatusReport--> CaseSession
//!               (Sigma1)               (Sigma3)
//!                          AwaitSigma2 --Sigma2Resume--> CaseSession (+ StatusReport)
//! ```
//!
//! The derivations, as the specification pins them:
//!
//! ```text
//! destinationId = HMAC-SHA256(IPK, initiatorRandom || rootPublicKey || fabricId(LE) || nodeId(LE))
//! SharedSecret  = ECDH(initiator ephemeral, responder ephemeral)          (x-coordinate)
//! S2K = HKDF(SharedSecret, IPK || responderRandom || responderEphPubKey || H(Sigma1), "Sigma2")
//! TBE2 = AES-128-CCM(S2K, "NCASE_Sigma2N", {NOC, ICAC?, Sig(TBS2), resumptionId})
//! S3K = HKDF(SharedSecret, IPK || H(Sigma1 || Sigma2), "Sigma3")
//! TBE3 = AES-128-CCM(S3K, "NCASE_Sigma3N", {NOC, ICAC?, Sig(TBS3)})
//! I2R || R2I || challenge = HKDF(SharedSecret, IPK || H(Sigma1 || Sigma2 || Sigma3), "SessionKeys")
//!
//! S1RK = HKDF(SharedSecret, initiatorRandom || resumptionId, "Sigma1_Resume"); MIC nonce "NCASE_SigmaS1"
//! S2RK = HKDF(SharedSecret, initiatorRandom || newResumptionId, "Sigma2_Resume"); MIC nonce "NCASE_SigmaS2"
//! resumed keys = HKDF(SharedSecret, initiatorRandom || resumptionId, "SessionResumptionKeys")
//! ```
//!
//! The resumed-key salt uses the id the initiator offered in `Sigma1`, not the new one
//! `Sigma2Resume` carries (connectedhomeip `CASESession.cpp` salts it with
//! `mResumeResumptionId`); only `S2RK` and its MIC use the new id. Each derivation is a
//! public function ([`destination_id`], [`sigma2_key`], [`sigma3_key`], [`session_keys`],
//! [`sigma1_resume_mic`], [`sigma2_resume_mic`], [`resumed_session_keys`]) that the state
//! machines call, so known-answer vectors pin the paths the handshake actually runs.
//!
//! The private NOC key never enters this module: signing goes through the injected
//! [`Signer`], so the key can stay in the vault (or an HSM). Ephemeral scalars, the shared
//! secret, `S2K`, `S3K`, the IPK and the session keys all wipe themselves on drop and print
//! as `<redacted>`.
//!
//! [`CaseResponder`] is the node side, used by tests and simulators so the initiator is
//! always exercised against a real peer.

use core::fmt;

use aes::Aes128;
use ccm::aead::{Aead, KeyInit, Payload};
use ccm::consts::{U13, U16};
use ccm::Ccm;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::cert::{verify_chain, CaseAuthTag, CertError, MatterCert, VerifiedNoc};
use crate::clock::UnixTime;
use crate::crypto::{
    hkdf_sha256, hmac_sha256, hmac_sha256_verify, sha256, CryptoError, EcdsaSignature,
    EphemeralKey, P256Point, Signer,
};
use crate::ids::{FabricId, NodeId, SecureSessionId};
use crate::message::ProtocolId;
use crate::secret::{compressed_fabric_id, Ipk, SessionKeys, SharedSecret, SigmaKey};
use crate::secure_channel::{
    optional_session_parameters, PayloadError, Random32, SecureChannelOpcode, SessionParameters,
};
use crate::secured::{NonceNodeId, SecureSession, SessionIdentity, SessionRole};
use crate::status::{secure_channel_code, GeneralCode, StatusReport, StatusReportError};
use crate::tlv::{TlvElement, TlvError, TlvStructure, TlvTag, TlvValue};

type Aes128Ccm = Ccm<Aes128, U16, U13>;

/// HKDF info for `S2K`.
pub const SIGMA2_INFO: &[u8] = b"Sigma2";
/// HKDF info for `S3K`.
pub const SIGMA3_INFO: &[u8] = b"Sigma3";
/// HKDF info for `S1RK`.
pub const SIGMA1_RESUME_INFO: &[u8] = b"Sigma1_Resume";
/// HKDF info for `S2RK`.
pub const SIGMA2_RESUME_INFO: &[u8] = b"Sigma2_Resume";
/// AES-CCM nonce for `TBEData2`.
pub const TBE2_NONCE: [u8; 13] = *b"NCASE_Sigma2N";
/// AES-CCM nonce for `TBEData3`.
pub const TBE3_NONCE: [u8; 13] = *b"NCASE_Sigma3N";
/// AES-CCM nonce for the Sigma1 resumption MIC.
pub const SIGMA1_RESUME_NONCE: [u8; 13] = *b"NCASE_SigmaS1";
/// AES-CCM nonce for the Sigma2Resume MIC.
pub const SIGMA2_RESUME_NONCE: [u8; 13] = *b"NCASE_SigmaS2";
/// Length of an AES-CCM MIC in CASE.
pub const MIC_LEN: usize = 16;

/// A 16-byte resumption id. Public on the wire; it names a [`ResumptionRecord`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResumptionId([u8; 16]);

impl ResumptionId {
    /// Length in bytes.
    pub const LEN: usize = 16;

    /// Wraps raw bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        ResumptionId(bytes)
    }

    /// A fresh id from the injected random source.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut bytes = [0u8; 16];
        rng.fill_bytes(&mut bytes);
        ResumptionId(bytes)
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for ResumptionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResumptionId(")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// Why a CASE handshake failed. Every failure is terminal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CaseError {
    /// A payload was malformed.
    #[error(transparent)]
    Payload(#[from] PayloadError),
    /// A status report was malformed.
    #[error(transparent)]
    StatusReport(#[from] StatusReportError),
    /// A key, point or signature problem (includes an ephemeral key off the curve).
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// A certificate did not parse or did not chain to the fabric root.
    #[error(transparent)]
    Cert(#[from] CertError),
    /// An encrypted payload (`TBEData2`, `TBEData3`) failed authentication.
    #[error("encrypted handshake payload failed authentication")]
    DecryptionFailed,
    /// AES-CCM refused to encrypt (only for absurd sizes).
    #[error("handshake encryption failed")]
    EncryptionFailed,
    /// The peer's NOC names another fabric.
    #[error("peer NOC is for fabric {got:#x}, expected {expected:#x}")]
    WrongFabric {
        /// Our fabric id.
        expected: u64,
        /// The fabric id in the peer's NOC.
        got: u64,
    },
    /// The peer's NOC names another node than the one this session targets.
    #[error("peer NOC is for node {got}, expected {expected}")]
    WrongNode {
        /// The node the initiator targeted.
        expected: NodeId,
        /// The node id in the peer's NOC.
        got: NodeId,
    },
    /// The peer's `TBSData` signature does not verify under its NOC key.
    #[error("handshake signature does not verify")]
    BadSignature,
    /// A resumption MIC does not verify.
    #[error("resumption MIC does not verify")]
    ResumeMicMismatch,
    /// A `Sigma1` destination id matches no fabric on this node.
    #[error("destination id matches no fabric on this node")]
    NoSharedTrustRoots,
    /// The injected signer's key is not the local NOC's key.
    #[error("signer key does not match the local NOC")]
    SignerMismatch,
    /// A resumption record is for another peer or fabric than the session.
    #[error("resumption record is for another peer or fabric")]
    ResumptionMismatch,
    /// A `Sigma2Resume` arrived but the initiator offered no resumption.
    #[error("Sigma2Resume without an offered resumption")]
    ResumptionNotOffered,
    /// A message with an opcode the current state does not accept.
    #[error("unexpected opcode {got:#04x} while waiting for {expected:#04x}")]
    UnexpectedMessage {
        /// The opcode the state was waiting for.
        expected: u8,
        /// The opcode that arrived.
        got: u8,
    },
    /// The peer ended the handshake with a non-success status report.
    #[error("peer reported failure: general code {general}, protocol code {protocol_code}")]
    PeerFailure {
        /// The general code.
        general: u16,
        /// The protocol code.
        protocol_code: u16,
    },
    /// Key derivation failed.
    #[error("key derivation failed")]
    KeyDerivation,
    /// The handshake is already over.
    #[error("the handshake is over")]
    Finished,
}

impl CaseError {
    /// The status report to send the peer for this failure, if one should be sent.
    pub fn status_report(&self) -> Option<StatusReport> {
        match self {
            CaseError::PeerFailure { .. } | CaseError::Finished => None,
            CaseError::NoSharedTrustRoots => Some(StatusReport {
                general: GeneralCode::FAILURE,
                protocol: ProtocolId::SECURE_CHANNEL,
                protocol_code: secure_channel_code::NO_SHARED_TRUST_ROOTS,
                data: Vec::new(),
            }),
            _ => Some(StatusReport::invalid_parameter()),
        }
    }
}

/// A Secure Channel message to send on the unsecured session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseMessage {
    /// The opcode.
    pub opcode: SecureChannelOpcode,
    /// The payload.
    pub payload: Vec<u8>,
}

fn structure_of(bytes: &[u8]) -> Result<TlvStructure, PayloadError> {
    match TlvElement::decode(bytes)?.value {
        TlvValue::Structure(s) => Ok(s),
        _ => Err(PayloadError::NotAStructure),
    }
}

fn required(s: &TlvStructure, tag: u8) -> Result<&TlvValue, PayloadError> {
    s.context(tag).ok_or(PayloadError::MissingField(tag))
}

fn bytes_field(s: &TlvStructure, tag: u8) -> Result<&[u8], PayloadError> {
    required(s, tag)?
        .as_bytes()
        .ok_or(PayloadError::InvalidField(tag))
}

fn optional_bytes(s: &TlvStructure, tag: u8) -> Result<Option<&[u8]>, PayloadError> {
    s.context(tag)
        .map(|v| v.as_bytes().ok_or(PayloadError::InvalidField(tag)))
        .transpose()
}

fn fixed<const N: usize>(bytes: &[u8], tag: u8) -> Result<[u8; N], PayloadError> {
    <[u8; N]>::try_from(bytes).map_err(|_| PayloadError::InvalidField(tag))
}

fn session_id_field(s: &TlvStructure, tag: u8) -> Result<SecureSessionId, PayloadError> {
    let raw = required(s, tag)?
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .ok_or(PayloadError::InvalidField(tag))?;
    Ok(SecureSessionId::new(raw)?)
}

fn point_field(s: &TlvStructure, tag: u8) -> Result<P256Point, CaseError> {
    Ok(P256Point::from_uncompressed(bytes_field(s, tag)?)?)
}

fn signature_field(s: &TlvStructure, tag: u8) -> Result<EcdsaSignature, CaseError> {
    Ok(EcdsaSignature::from_raw(bytes_field(s, tag)?)?)
}

fn encrypted_field(s: &TlvStructure, tag: u8) -> Result<Vec<u8>, PayloadError> {
    let bytes = bytes_field(s, tag)?;
    if bytes.len() < MIC_LEN {
        return Err(PayloadError::InvalidField(tag));
    }
    Ok(bytes.to_vec())
}

fn finish(structure: Result<TlvStructure, TlvError>) -> Vec<u8> {
    // Every builder below pushes distinct context tags, so `structure` is always `Ok`; an
    // `Err` would only drop the payload to an empty structure, which every peer refuses.
    TlvElement::anonymous(TlvValue::Structure(structure.unwrap_or_default())).to_bytes()
}

fn push_parameters(
    s: &mut TlvStructure,
    tag: u8,
    parameters: Option<SessionParameters>,
) -> Result<(), TlvError> {
    if let Some(p) = parameters {
        s.push(TlvTag::Context(tag), TlvValue::Structure(p.to_structure()?))?;
    }
    Ok(())
}

/// The resumption request a `Sigma1` may carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeRequest {
    /// The id of the session being resumed.
    pub resumption_id: ResumptionId,
    /// `initiatorResumeMIC`, proving the initiator holds the old shared secret.
    pub initiator_resume_mic: [u8; MIC_LEN],
}

/// `Sigma1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sigma1 {
    /// `initiatorRandom`.
    pub initiator_random: Random32,
    /// The session id the initiator allocated.
    pub initiator_session_id: SecureSessionId,
    /// `destinationId`.
    pub destination_id: [u8; 32],
    /// The initiator's ephemeral public key, a validated point.
    pub initiator_eph_pub_key: P256Point,
    /// The initiator's MRP parameters.
    pub session_parameters: Option<SessionParameters>,
    /// Resumption id and MIC, both or neither.
    pub resume: Option<ResumeRequest>,
}

impl Sigma1 {
    /// Parses the payload. A resumption id without a MIC (or the reverse) is refused.
    pub fn decode(payload: &[u8]) -> Result<Self, CaseError> {
        let s = structure_of(payload)?;
        let resume = match (optional_bytes(&s, 6)?, optional_bytes(&s, 7)?) {
            (None, None) => None,
            (Some(id), Some(mic)) => Some(ResumeRequest {
                resumption_id: ResumptionId(fixed(id, 6)?),
                initiator_resume_mic: fixed(mic, 7)?,
            }),
            (Some(_), None) => return Err(PayloadError::MissingField(7).into()),
            (None, Some(_)) => return Err(PayloadError::MissingField(6).into()),
        };
        Ok(Sigma1 {
            initiator_random: fixed(bytes_field(&s, 1)?, 1)?,
            initiator_session_id: session_id_field(&s, 2)?,
            destination_id: fixed(bytes_field(&s, 3)?, 3)?,
            initiator_eph_pub_key: point_field(&s, 4)?,
            session_parameters: optional_session_parameters(&s, 5)?,
            resume,
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new()
                .with_context(1, TlvValue::Bytes(self.initiator_random.to_vec()))?
                .with_context(
                    2,
                    TlvValue::UInt(u64::from(self.initiator_session_id.get())),
                )?
                .with_context(3, TlvValue::Bytes(self.destination_id.to_vec()))?
                .with_context(
                    4,
                    TlvValue::Bytes(self.initiator_eph_pub_key.to_bytes().to_vec()),
                )?;
            push_parameters(&mut s, 5, self.session_parameters)?;
            if let Some(resume) = &self.resume {
                s.push(
                    TlvTag::Context(6),
                    TlvValue::Bytes(resume.resumption_id.0.to_vec()),
                )?;
                s.push(
                    TlvTag::Context(7),
                    TlvValue::Bytes(resume.initiator_resume_mic.to_vec()),
                )?;
            }
            Ok(s)
        };
        finish(build())
    }
}

/// `Sigma2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sigma2 {
    /// `responderRandom`.
    pub responder_random: Random32,
    /// The session id the responder allocated.
    pub responder_session_id: SecureSessionId,
    /// The responder's ephemeral public key, a validated point.
    pub responder_eph_pub_key: P256Point,
    /// `TBEData2` ciphertext followed by its MIC (at least [`MIC_LEN`] bytes).
    pub encrypted2: Vec<u8>,
    /// The responder's MRP parameters.
    pub session_parameters: Option<SessionParameters>,
}

impl Sigma2 {
    /// Parses the payload.
    pub fn decode(payload: &[u8]) -> Result<Self, CaseError> {
        let s = structure_of(payload)?;
        Ok(Sigma2 {
            responder_random: fixed(bytes_field(&s, 1)?, 1)?,
            responder_session_id: session_id_field(&s, 2)?,
            responder_eph_pub_key: point_field(&s, 3)?,
            encrypted2: encrypted_field(&s, 4)?,
            session_parameters: optional_session_parameters(&s, 5)?,
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new()
                .with_context(1, TlvValue::Bytes(self.responder_random.to_vec()))?
                .with_context(
                    2,
                    TlvValue::UInt(u64::from(self.responder_session_id.get())),
                )?
                .with_context(
                    3,
                    TlvValue::Bytes(self.responder_eph_pub_key.to_bytes().to_vec()),
                )?
                .with_context(4, TlvValue::Bytes(self.encrypted2.clone()))?;
            push_parameters(&mut s, 5, self.session_parameters)?;
            Ok(s)
        };
        finish(build())
    }
}

/// `Sigma3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sigma3 {
    /// `TBEData3` ciphertext followed by its MIC.
    pub encrypted3: Vec<u8>,
}

impl Sigma3 {
    /// Parses the payload.
    pub fn decode(payload: &[u8]) -> Result<Self, CaseError> {
        let s = structure_of(payload)?;
        Ok(Sigma3 {
            encrypted3: encrypted_field(&s, 1)?,
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        finish(TlvStructure::new().with_context(1, TlvValue::Bytes(self.encrypted3.clone())))
    }
}

/// `Sigma2_Resume`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sigma2Resume {
    /// The new resumption id for the resumed session.
    pub resumption_id: ResumptionId,
    /// `sigma2ResumeMIC`.
    pub sigma2_resume_mic: [u8; MIC_LEN],
    /// The session id the responder allocated.
    pub responder_session_id: SecureSessionId,
    /// The responder's MRP parameters.
    pub session_parameters: Option<SessionParameters>,
}

impl Sigma2Resume {
    /// Parses the payload.
    pub fn decode(payload: &[u8]) -> Result<Self, CaseError> {
        let s = structure_of(payload)?;
        Ok(Sigma2Resume {
            resumption_id: ResumptionId(fixed(bytes_field(&s, 1)?, 1)?),
            sigma2_resume_mic: fixed(bytes_field(&s, 2)?, 2)?,
            responder_session_id: session_id_field(&s, 3)?,
            session_parameters: optional_session_parameters(&s, 4)?,
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new()
                .with_context(1, TlvValue::Bytes(self.resumption_id.0.to_vec()))?
                .with_context(2, TlvValue::Bytes(self.sigma2_resume_mic.to_vec()))?
                .with_context(
                    3,
                    TlvValue::UInt(u64::from(self.responder_session_id.get())),
                )?;
            push_parameters(&mut s, 4, self.session_parameters)?;
            Ok(s)
        };
        finish(build())
    }
}

/// `TBSData2` / `TBSData3`: `{NOC, ICAC?, sender ephemeral key, receiver ephemeral key}`.
fn tbs(noc: &[u8], icac: Option<&[u8]>, sender: &P256Point, receiver: &P256Point) -> Vec<u8> {
    let build = || -> Result<TlvStructure, TlvError> {
        let mut s = TlvStructure::new().with_context(1, TlvValue::Bytes(noc.to_vec()))?;
        if let Some(icac) = icac {
            s.push(TlvTag::Context(2), TlvValue::Bytes(icac.to_vec()))?;
        }
        s.push(
            TlvTag::Context(3),
            TlvValue::Bytes(sender.to_bytes().to_vec()),
        )?;
        s.push(
            TlvTag::Context(4),
            TlvValue::Bytes(receiver.to_bytes().to_vec()),
        )?;
        Ok(s)
    };
    finish(build())
}

/// The decrypted `TBEData2` / `TBEData3` (the latter without a resumption id).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tbe {
    noc: Vec<u8>,
    icac: Option<Vec<u8>>,
    signature: EcdsaSignature,
    resumption_id: Option<ResumptionId>,
}

impl Tbe {
    fn decode(bytes: &[u8], with_resumption_id: bool) -> Result<Self, CaseError> {
        let s = structure_of(bytes)?;
        let resumption_id = if with_resumption_id {
            Some(ResumptionId(fixed(bytes_field(&s, 4)?, 4)?))
        } else {
            None
        };
        Ok(Tbe {
            noc: bytes_field(&s, 1)?.to_vec(),
            icac: optional_bytes(&s, 2)?.map(<[u8]>::to_vec),
            signature: signature_field(&s, 3)?,
            resumption_id,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new().with_context(1, TlvValue::Bytes(self.noc.clone()))?;
            if let Some(icac) = &self.icac {
                s.push(TlvTag::Context(2), TlvValue::Bytes(icac.clone()))?;
            }
            s.push(
                TlvTag::Context(3),
                TlvValue::Bytes(self.signature.to_raw().to_vec()),
            )?;
            if let Some(id) = &self.resumption_id {
                s.push(TlvTag::Context(4), TlvValue::Bytes(id.0.to_vec()))?;
            }
            Ok(s)
        };
        finish(build())
    }
}

fn cipher(key: &SigmaKey) -> Aes128Ccm {
    Aes128Ccm::new(key.expose_secret().into())
}

fn seal(key: &SigmaKey, nonce: &[u8; 13], plaintext: &[u8]) -> Result<Vec<u8>, CaseError> {
    cipher(key)
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad: &[],
            },
        )
        .map_err(|_| CaseError::EncryptionFailed)
}

fn open(key: &SigmaKey, nonce: &[u8; 13], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CaseError> {
    cipher(key)
        .decrypt(
            nonce.into(),
            Payload {
                msg: sealed,
                aad: &[],
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CaseError::DecryptionFailed)
}

/// `HKDF-SHA256(SharedSecret, salt = concat(salt), info, 16)`.
fn sigma_key(shared: &SharedSecret, salt: &[&[u8]], info: &[u8]) -> Result<SigmaKey, CaseError> {
    let salt = Zeroizing::new(salt.concat());
    let mut okm = Zeroizing::new([0u8; 16]);
    if !hkdf_sha256(&salt, shared.expose_secret(), info, okm.as_mut()) {
        return Err(CaseError::KeyDerivation);
    }
    Ok(SigmaKey::from_bytes(*okm))
}

/// `destinationId = HMAC-SHA256(operational IPK, initiatorRandom || rootPublicKey ||
/// fabricId (LE) || nodeId (LE))`, naming the node a `Sigma1` is for.
pub fn destination_id(
    ipk: &Ipk,
    initiator_random: &Random32,
    root_public_key: &P256Point,
    fabric_id: FabricId,
    node_id: NodeId,
) -> [u8; 32] {
    hmac_sha256(
        ipk.expose_secret(),
        &[
            initiator_random,
            root_public_key.as_bytes(),
            &fabric_id.get().to_le_bytes(),
            &node_id.get().to_le_bytes(),
        ],
    )
}

/// `S2K = HKDF(SharedSecret, IPK || responderRandom || responderEphPubKey || SHA256(Sigma1),
/// "Sigma2")`, where `sigma1` is the exact `Sigma1` payload on the wire.
pub fn sigma2_key(
    shared: &SharedSecret,
    ipk: &Ipk,
    responder_random: &Random32,
    responder_eph_pub_key: &P256Point,
    sigma1: &[u8],
) -> Result<SigmaKey, CaseError> {
    let th1 = sha256(&[sigma1]);
    sigma_key(
        shared,
        &[
            ipk.expose_secret(),
            responder_random,
            responder_eph_pub_key.as_bytes(),
            &th1,
        ],
        SIGMA2_INFO,
    )
}

/// `S3K = HKDF(SharedSecret, IPK || SHA256(Sigma1 || Sigma2), "Sigma3")`.
pub fn sigma3_key(
    shared: &SharedSecret,
    ipk: &Ipk,
    sigma1: &[u8],
    sigma2: &[u8],
) -> Result<SigmaKey, CaseError> {
    let th2 = sha256(&[sigma1, sigma2]);
    sigma_key(shared, &[ipk.expose_secret(), &th2], SIGMA3_INFO)
}

/// `I2R || R2I || challenge = HKDF(SharedSecret, IPK || SHA256(Sigma1 || Sigma2 || Sigma3),
/// "SessionKeys")` for a full handshake.
pub fn session_keys(
    shared: &SharedSecret,
    ipk: &Ipk,
    sigma1: &[u8],
    sigma2: &[u8],
    sigma3: &[u8],
) -> Result<SessionKeys, CaseError> {
    let th3 = sha256(&[sigma1, sigma2, sigma3]);
    let salt = Zeroizing::new([ipk.expose_secret().as_slice(), &th3].concat());
    SessionKeys::derive(shared.expose_secret(), &salt).ok_or(CaseError::KeyDerivation)
}

/// `initiatorResumeMIC`: AES-CCM over an empty message under
/// `S1RK = HKDF(SharedSecret, initiatorRandom || resumptionId, "Sigma1_Resume")`, nonce
/// `NCASE_SigmaS1`. `resumption_id` is the id `Sigma1` offers.
pub fn sigma1_resume_mic(
    shared: &SharedSecret,
    initiator_random: &Random32,
    resumption_id: &ResumptionId,
) -> Result<[u8; MIC_LEN], CaseError> {
    resume_mic(
        shared,
        initiator_random,
        resumption_id,
        SIGMA1_RESUME_INFO,
        &SIGMA1_RESUME_NONCE,
    )
}

/// `sigma2ResumeMIC`: AES-CCM over an empty message under
/// `S2RK = HKDF(SharedSecret, initiatorRandom || newResumptionId, "Sigma2_Resume")`, nonce
/// `NCASE_SigmaS2`. `new_resumption_id` is the fresh id `Sigma2Resume` carries.
pub fn sigma2_resume_mic(
    shared: &SharedSecret,
    initiator_random: &Random32,
    new_resumption_id: &ResumptionId,
) -> Result<[u8; MIC_LEN], CaseError> {
    resume_mic(
        shared,
        initiator_random,
        new_resumption_id,
        SIGMA2_RESUME_INFO,
        &SIGMA2_RESUME_NONCE,
    )
}

/// Keys for a resumed session: `I2R || R2I || challenge = HKDF(SharedSecret,
/// initiatorRandom || resumptionId, "SessionResumptionKeys")`.
///
/// `sigma1_resumption_id` is the id the initiator offered in `Sigma1` (the old one), not the
/// new id from `Sigma2Resume`; this is what connectedhomeip derives (`CASESession.cpp`,
/// `mResumeResumptionId`), so any other choice fails every secured message on a real node.
pub fn resumed_session_keys(
    shared: &SharedSecret,
    initiator_random: &Random32,
    sigma1_resumption_id: &ResumptionId,
) -> Result<SessionKeys, CaseError> {
    let salt = [initiator_random.as_slice(), sigma1_resumption_id.as_bytes()].concat();
    SessionKeys::derive_with_info(shared.expose_secret(), &salt, SessionKeys::RESUMPTION_INFO)
        .ok_or(CaseError::KeyDerivation)
}

/// The resumption MIC: AES-CCM over an empty message under `S1RK` or `S2RK`.
fn resume_mic(
    shared: &SharedSecret,
    initiator_random: &Random32,
    resumption_id: &ResumptionId,
    info: &[u8],
    nonce: &[u8; 13],
) -> Result<[u8; MIC_LEN], CaseError> {
    let key = sigma_key(shared, &[initiator_random, resumption_id.as_bytes()], info)?;
    let tag = seal(&key, nonce, &[])?;
    <[u8; MIC_LEN]>::try_from(tag.as_slice()).map_err(|_| CaseError::EncryptionFailed)
}

fn verify_resume_mic(
    shared: &SharedSecret,
    initiator_random: &Random32,
    resumption_id: &ResumptionId,
    info: &[u8],
    nonce: &[u8; 13],
    mic: &[u8; MIC_LEN],
) -> Result<(), CaseError> {
    let key = sigma_key(shared, &[initiator_random, resumption_id.as_bytes()], info)?;
    open(&key, nonce, mic)
        .map(|_| ())
        .map_err(|_| CaseError::ResumeMicMismatch)
}

/// This node's operational identity on one fabric: the trusted root, its own NOC (and
/// ICAC), and the operational IPK. Built once from a chain that verifies; the private NOC
/// key is not here (it comes in as a [`Signer`]).
#[derive(Debug, Clone)]
pub struct CaseCredentials {
    rcac: MatterCert,
    icac: Option<MatterCert>,
    noc: MatterCert,
    noc_tlv: Vec<u8>,
    icac_tlv: Option<Vec<u8>>,
    own: VerifiedNoc,
    ipk: Ipk,
}

impl CaseCredentials {
    /// Credentials from a chain and the operational IPK (already derived from the epoch
    /// key). The chain must verify to `rcac`.
    pub fn new(
        rcac: MatterCert,
        icac: Option<MatterCert>,
        noc: MatterCert,
        operational_ipk: Ipk,
    ) -> Result<Self, CaseError> {
        let own = verify_chain(&noc, icac.as_ref(), &rcac, None)?;
        let noc_tlv = noc.encode_tlv()?;
        let icac_tlv = icac.as_ref().map(MatterCert::encode_tlv).transpose()?;
        Ok(CaseCredentials {
            rcac,
            icac,
            noc,
            noc_tlv,
            icac_tlv,
            own,
            ipk: operational_ipk,
        })
    }

    /// Credentials from a chain and the IPK epoch key, deriving the operational IPK from the
    /// compressed fabric id.
    pub fn from_epoch_key(
        rcac: MatterCert,
        icac: Option<MatterCert>,
        noc: MatterCert,
        epoch_key: &Ipk,
    ) -> Result<Self, CaseError> {
        let own = verify_chain(&noc, icac.as_ref(), &rcac, None)?;
        let cfid = compressed_fabric_id(rcac.public_key(), own.fabric_id)
            .ok_or(CaseError::KeyDerivation)?;
        let ipk = epoch_key
            .operational(cfid)
            .ok_or(CaseError::KeyDerivation)?;
        Self::new(rcac, icac, noc, ipk)
    }

    /// This node's id.
    pub fn node_id(&self) -> NodeId {
        self.own.node_id
    }

    /// The fabric id.
    pub fn fabric_id(&self) -> FabricId {
        self.own.fabric_id
    }

    /// The trusted root.
    pub fn rcac(&self) -> &MatterCert {
        &self.rcac
    }

    /// This node's NOC.
    pub fn noc(&self) -> &MatterCert {
        &self.noc
    }

    /// This node's ICAC, if any.
    pub fn icac(&self) -> Option<&MatterCert> {
        self.icac.as_ref()
    }

    /// `destinationId` for a `Sigma1` from `initiator_random` aimed at `target`.
    pub fn destination_id(&self, initiator_random: &Random32, target: NodeId) -> [u8; 32] {
        destination_id(
            &self.ipk,
            initiator_random,
            self.rcac.public_key(),
            self.own.fabric_id,
            target,
        )
    }

    /// Constant-time check that `destination_id` names this node on this fabric.
    fn names_this_node(&self, initiator_random: &Random32, destination_id: &[u8; 32]) -> bool {
        hmac_sha256_verify(
            self.ipk.expose_secret(),
            &[
                initiator_random,
                self.rcac.public_key().as_bytes(),
                &self.own.fabric_id.get().to_le_bytes(),
                &self.own.node_id.get().to_le_bytes(),
            ],
            destination_id,
        )
    }

    /// Parses and verifies a peer's chain to our root (strict extension rules included) and
    /// checks it is on our fabric.
    fn verify_peer(
        &self,
        noc: &[u8],
        icac: Option<&[u8]>,
        at: Option<UnixTime>,
    ) -> Result<VerifiedNoc, CaseError> {
        let noc = MatterCert::decode_tlv(noc)?;
        let icac = icac.map(MatterCert::decode_tlv).transpose()?;
        let peer = verify_chain(&noc, icac.as_ref(), &self.rcac, at)?;
        if peer.fabric_id != self.own.fabric_id {
            return Err(CaseError::WrongFabric {
                expected: self.own.fabric_id.get(),
                got: peer.fabric_id.get(),
            });
        }
        Ok(peer)
    }

    fn check_signer(&self, signer: &dyn Signer) -> Result<(), CaseError> {
        if signer.public_key() == self.own.public_key {
            Ok(())
        } else {
            Err(CaseError::SignerMismatch)
        }
    }
}

/// What a later `Sigma1` needs to resume a session in one round trip. The shared secret is
/// wiped on drop and redacted in `Debug`; persist it only through the vault.
#[derive(Debug, Clone)]
pub struct ResumptionRecord {
    resumption_id: ResumptionId,
    shared_secret: SharedSecret,
    peer_node_id: NodeId,
    fabric_id: FabricId,
    peer_case_auth_tags: Vec<CaseAuthTag>,
}

impl ResumptionRecord {
    /// Restores a record (for example from the vault).
    pub fn from_parts(
        resumption_id: ResumptionId,
        shared_secret: SharedSecret,
        peer_node_id: NodeId,
        fabric_id: FabricId,
        peer_case_auth_tags: Vec<CaseAuthTag>,
    ) -> Self {
        ResumptionRecord {
            resumption_id,
            shared_secret,
            peer_node_id,
            fabric_id,
            peer_case_auth_tags,
        }
    }

    /// The resumption id.
    pub fn resumption_id(&self) -> ResumptionId {
        self.resumption_id
    }

    /// The shared secret, for the vault.
    pub fn shared_secret(&self) -> &SharedSecret {
        &self.shared_secret
    }

    /// The peer's node id.
    pub fn peer_node_id(&self) -> NodeId {
        self.peer_node_id
    }

    /// The fabric id.
    pub fn fabric_id(&self) -> FabricId {
        self.fabric_id
    }

    /// The peer's CASE Authenticated Tags.
    pub fn peer_case_auth_tags(&self) -> &[CaseAuthTag] {
        &self.peer_case_auth_tags
    }
}

/// An established CASE session, as either side sees it.
#[derive(Debug)]
pub struct CaseSession {
    /// The session keys.
    pub keys: SessionKeys,
    /// The session id this side allocated.
    pub local_session_id: SecureSessionId,
    /// The session id the peer allocated.
    pub peer_session_id: SecureSessionId,
    /// This node's id.
    pub local_node_id: NodeId,
    /// The authenticated peer node id.
    pub peer_node_id: NodeId,
    /// The fabric.
    pub fabric_id: FabricId,
    /// The peer's CASE Authenticated Tags.
    pub peer_case_auth_tags: Vec<CaseAuthTag>,
    /// The peer's MRP parameters, if it sent any.
    pub peer_parameters: Option<SessionParameters>,
    /// Which side this is.
    pub role: SessionRole,
    /// What a later handshake needs to resume this session.
    pub resumption_record: ResumptionRecord,
    /// True when this session came from `Sigma2Resume` rather than a full handshake.
    pub resumed: bool,
}

impl CaseSession {
    /// The secure session: random initial send counter, operational node ids in the nonce.
    pub fn into_secure_session<R: CryptoRng + ?Sized>(self, rng: &mut R) -> SecureSession {
        let identity = SessionIdentity {
            local_session_id: self.local_session_id,
            peer_session_id: self.peer_session_id,
            local_node: NonceNodeId::from(self.local_node_id),
            peer_node: NonceNodeId::from(self.peer_node_id),
        };
        SecureSession::new(self.role, self.keys, identity, rng)
    }
}

/// The initiator before anything is sent.
#[derive(Debug)]
pub struct CaseInitiator {
    credentials: CaseCredentials,
    peer: NodeId,
    local_session_id: SecureSessionId,
    session_parameters: Option<SessionParameters>,
    resumption: Option<ResumptionRecord>,
}

/// The initiator after `Sigma1`, waiting for `Sigma2` or `Sigma2Resume`.
#[derive(Debug)]
pub struct AwaitSigma2 {
    credentials: CaseCredentials,
    peer: NodeId,
    local_session_id: SecureSessionId,
    ephemeral: EphemeralKey,
    initiator_random: Random32,
    sigma1: Vec<u8>,
    resumption: Option<ResumptionRecord>,
}

/// The initiator after `Sigma3`, waiting for the responder's status report.
#[derive(Debug)]
pub struct AwaitStatus {
    session: CaseSession,
}

impl CaseInitiator {
    /// An initiator for a full handshake with `peer`, allocating `local_session_id`.
    pub fn new(
        credentials: CaseCredentials,
        peer: NodeId,
        local_session_id: SecureSessionId,
        session_parameters: Option<SessionParameters>,
    ) -> Self {
        CaseInitiator {
            credentials,
            peer,
            local_session_id,
            session_parameters,
            resumption: None,
        }
    }

    /// Offers to resume an earlier session with the same peer on the same fabric.
    pub fn with_resumption(mut self, record: ResumptionRecord) -> Result<Self, CaseError> {
        if record.peer_node_id != self.peer || record.fabric_id != self.credentials.fabric_id() {
            return Err(CaseError::ResumptionMismatch);
        }
        self.resumption = Some(record);
        Ok(self)
    }

    /// Emits `Sigma1`.
    pub fn start<R: CryptoRng + ?Sized>(
        self,
        rng: &mut R,
    ) -> Result<(AwaitSigma2, CaseMessage), CaseError> {
        let mut initiator_random: Random32 = [0; 32];
        rng.fill_bytes(&mut initiator_random);
        let ephemeral = EphemeralKey::generate(rng)?;
        let resume = match &self.resumption {
            Some(record) => Some(ResumeRequest {
                resumption_id: record.resumption_id,
                initiator_resume_mic: sigma1_resume_mic(
                    &record.shared_secret,
                    &initiator_random,
                    &record.resumption_id,
                )?,
            }),
            None => None,
        };
        let sigma1 = Sigma1 {
            initiator_random,
            initiator_session_id: self.local_session_id,
            destination_id: self
                .credentials
                .destination_id(&initiator_random, self.peer),
            initiator_eph_pub_key: ephemeral.public_key().clone(),
            session_parameters: self.session_parameters,
            resume,
        };
        let payload = sigma1.encode();
        let message = CaseMessage {
            opcode: SecureChannelOpcode::CaseSigma1,
            payload: payload.clone(),
        };
        Ok((
            AwaitSigma2 {
                credentials: self.credentials,
                peer: self.peer,
                local_session_id: self.local_session_id,
                ephemeral,
                initiator_random,
                sigma1: payload,
                resumption: self.resumption,
            },
            message,
        ))
    }
}

impl AwaitSigma2 {
    /// Whether resumption was offered in `Sigma1`.
    pub fn offered_resumption(&self) -> bool {
        self.resumption.is_some()
    }

    /// Processes `Sigma2`: ECDH, `S2K`, decrypts `TBEData2`, verifies the responder's chain
    /// to our root, its fabric and node id, and its signature; then signs and encrypts
    /// `TBEData3` and emits `Sigma3`. `at` is the calendar time for certificate validity, if
    /// the caller knows it.
    pub fn on_sigma2(
        self,
        payload: &[u8],
        signer: &dyn Signer,
        at: Option<UnixTime>,
    ) -> Result<(AwaitStatus, CaseMessage), CaseError> {
        let creds = &self.credentials;
        creds.check_signer(signer)?;
        let sigma2 = Sigma2::decode(payload)?;
        let responder_eph = &sigma2.responder_eph_pub_key;
        let shared = self.ephemeral.diffie_hellman(responder_eph)?;
        let s2k = sigma2_key(
            &shared,
            &creds.ipk,
            &sigma2.responder_random,
            responder_eph,
            &self.sigma1,
        )?;
        let plaintext = open(&s2k, &TBE2_NONCE, &sigma2.encrypted2)?;
        let tbe2 = Tbe::decode(&plaintext, true)?;
        let resumption_id = tbe2.resumption_id.ok_or(PayloadError::MissingField(4))?;

        let peer = creds.verify_peer(&tbe2.noc, tbe2.icac.as_deref(), at)?;
        if peer.node_id != self.peer {
            return Err(CaseError::WrongNode {
                expected: self.peer,
                got: peer.node_id,
            });
        }
        let tbs2 = tbs(
            &tbe2.noc,
            tbe2.icac.as_deref(),
            responder_eph,
            self.ephemeral.public_key(),
        );
        peer.public_key
            .verify(&tbs2, &tbe2.signature)
            .map_err(|_| CaseError::BadSignature)?;

        let s3k = sigma3_key(&shared, &creds.ipk, &self.sigma1, payload)?;
        let tbs3 = tbs(
            &creds.noc_tlv,
            creds.icac_tlv.as_deref(),
            self.ephemeral.public_key(),
            responder_eph,
        );
        let tbe3 = Tbe {
            noc: creds.noc_tlv.clone(),
            icac: creds.icac_tlv.clone(),
            signature: signer.sign(&tbs3)?,
            resumption_id: None,
        };
        let sigma3 = Sigma3 {
            encrypted3: seal(&s3k, &TBE3_NONCE, &tbe3.encode())?,
        }
        .encode();
        let keys = session_keys(&shared, &creds.ipk, &self.sigma1, payload, &sigma3)?;

        let session = CaseSession {
            keys,
            local_session_id: self.local_session_id,
            peer_session_id: sigma2.responder_session_id,
            local_node_id: creds.node_id(),
            peer_node_id: peer.node_id,
            fabric_id: creds.fabric_id(),
            peer_case_auth_tags: peer.case_auth_tags.clone(),
            peer_parameters: sigma2.session_parameters,
            role: SessionRole::Initiator,
            resumption_record: ResumptionRecord {
                resumption_id,
                shared_secret: shared,
                peer_node_id: peer.node_id,
                fabric_id: creds.fabric_id(),
                peer_case_auth_tags: peer.case_auth_tags,
            },
            resumed: false,
        };
        Ok((
            AwaitStatus { session },
            CaseMessage {
                opcode: SecureChannelOpcode::CaseSigma3,
                payload: sigma3,
            },
        ))
    }

    /// Processes `Sigma2Resume`: verifies the MIC under the resumed shared secret and
    /// derives the resumed keys. Returns the session and the success status report to send.
    pub fn on_sigma2_resume(self, payload: &[u8]) -> Result<(CaseSession, CaseMessage), CaseError> {
        let record = self.resumption.ok_or(CaseError::ResumptionNotOffered)?;
        let resume = Sigma2Resume::decode(payload)?;
        verify_resume_mic(
            &record.shared_secret,
            &self.initiator_random,
            &resume.resumption_id,
            SIGMA2_RESUME_INFO,
            &SIGMA2_RESUME_NONCE,
            &resume.sigma2_resume_mic,
        )?;
        // The resumed keys are salted with the id we offered in Sigma1, not the new one.
        let keys = resumed_session_keys(
            &record.shared_secret,
            &self.initiator_random,
            &record.resumption_id,
        )?;
        let session = CaseSession {
            keys,
            local_session_id: self.local_session_id,
            peer_session_id: resume.responder_session_id,
            local_node_id: self.credentials.node_id(),
            peer_node_id: record.peer_node_id,
            fabric_id: record.fabric_id,
            peer_case_auth_tags: record.peer_case_auth_tags.clone(),
            peer_parameters: resume.session_parameters,
            role: SessionRole::Initiator,
            resumption_record: ResumptionRecord {
                resumption_id: resume.resumption_id,
                ..record
            },
            resumed: true,
        };
        Ok((
            session,
            CaseMessage {
                opcode: SecureChannelOpcode::StatusReport,
                payload: StatusReport::session_establishment_success().encode(),
            },
        ))
    }
}

fn peer_failure(payload: &[u8]) -> CaseError {
    match StatusReport::decode(payload) {
        Ok(report) => CaseError::PeerFailure {
            general: report.general.get(),
            protocol_code: report.protocol_code,
        },
        Err(e) => e.into(),
    }
}

impl AwaitStatus {
    /// Parses the responder's status report: success yields the session.
    pub fn on_status_report(self, payload: &[u8]) -> Result<CaseSession, CaseError> {
        let report = StatusReport::decode(payload)?;
        if !report.is_session_establishment_success() {
            return Err(CaseError::PeerFailure {
                general: report.general.get(),
                protocol_code: report.protocol_code,
            });
        }
        Ok(self.session)
    }
}

/// The initiator as one value, for a reducer.
#[derive(Debug)]
pub enum CaseHandshake {
    /// Nothing sent yet.
    Init(Box<CaseInitiator>),
    /// `Sigma1` sent.
    AwaitSigma2(Box<AwaitSigma2>),
    /// `Sigma3` sent.
    AwaitStatus(Box<AwaitStatus>),
    /// The session is established.
    Established(Box<CaseSession>),
    /// The handshake failed.
    Failed(CaseError),
}

fn unexpected(expected: SecureChannelOpcode, got: SecureChannelOpcode) -> CaseError {
    CaseError::UnexpectedMessage {
        expected: expected.byte(),
        got: got.byte(),
    }
}

impl CaseHandshake {
    /// A new initiator.
    pub fn new(initiator: CaseInitiator) -> Self {
        CaseHandshake::Init(Box::new(initiator))
    }

    /// Advances on `input` (`None` to start). Returns the next state and the message to
    /// send, if any. On failure the message is the status report for the peer.
    pub fn step<R: CryptoRng + ?Sized>(
        self,
        input: Option<(SecureChannelOpcode, &[u8])>,
        signer: &dyn Signer,
        at: Option<UnixTime>,
        rng: &mut R,
    ) -> (CaseHandshake, Option<CaseMessage>) {
        let result = match (self, input) {
            (CaseHandshake::Init(init), None) => init
                .start(rng)
                .map(|(next, m)| (CaseHandshake::AwaitSigma2(Box::new(next)), Some(m))),
            (CaseHandshake::AwaitSigma2(state), Some((opcode, payload))) => match opcode {
                SecureChannelOpcode::CaseSigma2 => state
                    .on_sigma2(payload, signer, at)
                    .map(|(next, m)| (CaseHandshake::AwaitStatus(Box::new(next)), Some(m))),
                SecureChannelOpcode::CaseSigma2Resume => state
                    .on_sigma2_resume(payload)
                    .map(|(session, m)| (CaseHandshake::Established(Box::new(session)), Some(m))),
                SecureChannelOpcode::StatusReport => Err(peer_failure(payload)),
                other => Err(unexpected(SecureChannelOpcode::CaseSigma2, other)),
            },
            (CaseHandshake::AwaitStatus(state), Some((opcode, payload))) => {
                if opcode == SecureChannelOpcode::StatusReport {
                    state
                        .on_status_report(payload)
                        .map(|session| (CaseHandshake::Established(Box::new(session)), None))
                } else {
                    Err(unexpected(SecureChannelOpcode::StatusReport, opcode))
                }
            }
            (CaseHandshake::Failed(error), _) => Err(error),
            (CaseHandshake::Established(_), _) | (_, None) => Err(CaseError::Finished),
            (CaseHandshake::Init(_), Some((opcode, _))) => {
                Err(unexpected(SecureChannelOpcode::CaseSigma1, opcode))
            }
        };
        match result {
            Ok(next) => next,
            Err(error) => {
                let report = error.status_report().map(|r| CaseMessage {
                    opcode: SecureChannelOpcode::StatusReport,
                    payload: r.encode(),
                });
                (CaseHandshake::Failed(error), report)
            }
        }
    }
}

/// The node side of CASE, for tests and simulators. It signs with whatever [`Signer`] it is
/// given (so a test can make it forge a signature) and can be told to skip the destination
/// id check (so a test can make it answer for a node or fabric it is not).
#[derive(Debug)]
pub struct CaseResponder {
    credentials: CaseCredentials,
    local_session_id: SecureSessionId,
    session_parameters: Option<SessionParameters>,
    resumption_records: Vec<ResumptionRecord>,
    check_destination: bool,
}

/// What the responder answers a `Sigma1` with.
#[derive(Debug)]
pub enum ResponderReply {
    /// A full handshake: `Sigma2`, then wait for `Sigma3`.
    Sigma2(Box<ResponderAwaitSigma3>, CaseMessage),
    /// A resumed session: `Sigma2Resume`. (The initiator's status report follows.)
    Resumed(Box<CaseSession>, CaseMessage),
}

/// The responder after `Sigma2`, waiting for `Sigma3`.
#[derive(Debug)]
pub struct ResponderAwaitSigma3 {
    credentials: CaseCredentials,
    local_session_id: SecureSessionId,
    peer_session_id: SecureSessionId,
    peer_parameters: Option<SessionParameters>,
    shared: SharedSecret,
    initiator_eph: P256Point,
    responder_eph: P256Point,
    sigma1: Vec<u8>,
    sigma2: Vec<u8>,
    resumption_id: ResumptionId,
}

impl CaseResponder {
    /// A responder holding `credentials`, allocating `local_session_id`.
    pub fn new(
        credentials: CaseCredentials,
        local_session_id: SecureSessionId,
        session_parameters: Option<SessionParameters>,
    ) -> Self {
        CaseResponder {
            credentials,
            local_session_id,
            session_parameters,
            resumption_records: Vec::new(),
            check_destination: true,
        }
    }

    /// Remembers a session the initiator may ask to resume.
    pub fn with_resumption_record(mut self, record: ResumptionRecord) -> Self {
        self.resumption_records.push(record);
        self
    }

    /// Simulates a hostile or misconfigured node that answers any destination id.
    pub fn ignoring_destination_id(mut self) -> Self {
        self.check_destination = false;
        self
    }

    /// Answers `Sigma1`: `Sigma2Resume` when it names a known record with a valid MIC,
    /// otherwise a full `Sigma2`.
    pub fn on_sigma1<R: CryptoRng + ?Sized>(
        self,
        payload: &[u8],
        signer: &dyn Signer,
        rng: &mut R,
    ) -> Result<ResponderReply, CaseError> {
        let sigma1 = Sigma1::decode(payload)?;
        let creds = &self.credentials;
        if self.check_destination
            && !creds.names_this_node(&sigma1.initiator_random, &sigma1.destination_id)
        {
            return Err(CaseError::NoSharedTrustRoots);
        }

        if let Some(resume) = &sigma1.resume {
            let record = self
                .resumption_records
                .iter()
                .find(|r| r.resumption_id == resume.resumption_id);
            if let Some(record) = record {
                let valid = verify_resume_mic(
                    &record.shared_secret,
                    &sigma1.initiator_random,
                    &resume.resumption_id,
                    SIGMA1_RESUME_INFO,
                    &SIGMA1_RESUME_NONCE,
                    &resume.initiator_resume_mic,
                )
                .is_ok();
                if valid {
                    return self.resume(&sigma1, record.clone(), rng);
                }
            }
        }

        let mut responder_random: Random32 = [0; 32];
        rng.fill_bytes(&mut responder_random);
        let ephemeral = EphemeralKey::generate(rng)?;
        let shared = ephemeral.diffie_hellman(&sigma1.initiator_eph_pub_key)?;
        let resumption_id = ResumptionId::generate(rng);
        let tbs2 = tbs(
            &creds.noc_tlv,
            creds.icac_tlv.as_deref(),
            ephemeral.public_key(),
            &sigma1.initiator_eph_pub_key,
        );
        let tbe2 = Tbe {
            noc: creds.noc_tlv.clone(),
            icac: creds.icac_tlv.clone(),
            signature: signer.sign(&tbs2)?,
            resumption_id: Some(resumption_id),
        };
        let s2k = sigma2_key(
            &shared,
            &creds.ipk,
            &responder_random,
            ephemeral.public_key(),
            payload,
        )?;
        let sigma2 = Sigma2 {
            responder_random,
            responder_session_id: self.local_session_id,
            responder_eph_pub_key: ephemeral.public_key().clone(),
            encrypted2: seal(&s2k, &TBE2_NONCE, &tbe2.encode())?,
            session_parameters: self.session_parameters,
        }
        .encode();
        let next = ResponderAwaitSigma3 {
            local_session_id: self.local_session_id,
            peer_session_id: sigma1.initiator_session_id,
            peer_parameters: sigma1.session_parameters,
            shared,
            initiator_eph: sigma1.initiator_eph_pub_key,
            responder_eph: ephemeral.public_key().clone(),
            sigma1: payload.to_vec(),
            sigma2: sigma2.clone(),
            resumption_id,
            credentials: self.credentials,
        };
        Ok(ResponderReply::Sigma2(
            Box::new(next),
            CaseMessage {
                opcode: SecureChannelOpcode::CaseSigma2,
                payload: sigma2,
            },
        ))
    }

    fn resume<R: CryptoRng + ?Sized>(
        &self,
        sigma1: &Sigma1,
        record: ResumptionRecord,
        rng: &mut R,
    ) -> Result<ResponderReply, CaseError> {
        let new_id = ResumptionId::generate(rng);
        let mic = sigma2_resume_mic(&record.shared_secret, &sigma1.initiator_random, &new_id)?;
        // `record` was found by the id Sigma1 offered; the resumed keys are salted with that
        // id, not the new one.
        let keys = resumed_session_keys(
            &record.shared_secret,
            &sigma1.initiator_random,
            &record.resumption_id,
        )?;
        let message = Sigma2Resume {
            resumption_id: new_id,
            sigma2_resume_mic: mic,
            responder_session_id: self.local_session_id,
            session_parameters: self.session_parameters,
        }
        .encode();
        let session = CaseSession {
            keys,
            local_session_id: self.local_session_id,
            peer_session_id: sigma1.initiator_session_id,
            local_node_id: self.credentials.node_id(),
            peer_node_id: record.peer_node_id,
            fabric_id: record.fabric_id,
            peer_case_auth_tags: record.peer_case_auth_tags.clone(),
            peer_parameters: sigma1.session_parameters,
            role: SessionRole::Responder,
            resumption_record: ResumptionRecord {
                resumption_id: new_id,
                ..record
            },
            resumed: true,
        };
        Ok(ResponderReply::Resumed(
            Box::new(session),
            CaseMessage {
                opcode: SecureChannelOpcode::CaseSigma2Resume,
                payload: message,
            },
        ))
    }
}

impl ResponderAwaitSigma3 {
    /// Processes `Sigma3`: decrypts `TBEData3`, verifies the initiator's chain and
    /// signature, derives the session keys, and returns the success status report.
    pub fn on_sigma3(
        self,
        payload: &[u8],
        at: Option<UnixTime>,
    ) -> Result<(CaseSession, CaseMessage), CaseError> {
        let creds = &self.credentials;
        let sigma3 = Sigma3::decode(payload)?;
        let s3k = sigma3_key(&self.shared, &creds.ipk, &self.sigma1, &self.sigma2)?;
        let plaintext = open(&s3k, &TBE3_NONCE, &sigma3.encrypted3)?;
        let tbe3 = Tbe::decode(&plaintext, false)?;
        let peer = creds.verify_peer(&tbe3.noc, tbe3.icac.as_deref(), at)?;
        let tbs3 = tbs(
            &tbe3.noc,
            tbe3.icac.as_deref(),
            &self.initiator_eph,
            &self.responder_eph,
        );
        peer.public_key
            .verify(&tbs3, &tbe3.signature)
            .map_err(|_| CaseError::BadSignature)?;
        let keys = session_keys(
            &self.shared,
            &creds.ipk,
            &self.sigma1,
            &self.sigma2,
            payload,
        )?;
        let session = CaseSession {
            keys,
            local_session_id: self.local_session_id,
            peer_session_id: self.peer_session_id,
            local_node_id: creds.node_id(),
            peer_node_id: peer.node_id,
            fabric_id: creds.fabric_id(),
            peer_case_auth_tags: peer.case_auth_tags.clone(),
            peer_parameters: self.peer_parameters,
            role: SessionRole::Responder,
            resumption_record: ResumptionRecord {
                resumption_id: self.resumption_id,
                shared_secret: self.shared.clone(),
                peer_node_id: peer.node_id,
                fabric_id: creds.fabric_id(),
                peer_case_auth_tags: peer.case_auth_tags,
            },
            resumed: false,
        };
        Ok((
            session,
            CaseMessage {
                opcode: SecureChannelOpcode::StatusReport,
                payload: StatusReport::session_establishment_success().encode(),
            },
        ))
    }
}
