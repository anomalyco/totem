//! PASE (Matter Core Specification 4.14.1): the passcode-authenticated session a
//! commissioner opens to a device before it has any operational credentials.
//!
//! The commissioner is the SPAKE2+ prover. [`PaseProver`] is a typestate machine: each state
//! is its own type and each transition consumes it, so a `Pake2` cannot be processed before a
//! `PBKDFParamResponse` and nothing can be processed twice:
//!
//! ```text
//! ProverInit ──start──▶ AwaitPbkdfResponse ──PBKDFParamResponse──▶ AwaitPake2
//!      (sends PBKDFParamRequest)            (sends Pake1)
//! AwaitPake2 ──Pake2──▶ AwaitStatus ──StatusReport(success)──▶ PaseSession
//!            (sends Pake3)
//! ```
//!
//! [`PaseHandshake`] wraps the states in one enum with a `step` function, matching the
//! `(state, input) -> (state, output)` reducer shape; anything out of order lands in
//! `Failed`. [`PaseVerifier`] is the device side, used by tests and simulators so the prover
//! is always exercised against a real peer.

use rand_core::CryptoRng;

use crate::crypto::P256Point;
use crate::ids::SecureSessionId;
use crate::onboarding::Passcode;
use crate::secret::{PakeKey, SessionKeys};
use crate::secure_channel::{
    PayloadError, PbkdfParamRequest, PbkdfParamResponse, PbkdfParameters, Random32,
    SecureChannelOpcode, SessionParameters,
};
use crate::secured::{NonceNodeId, SecureSession, SessionIdentity, SessionRole};
use crate::spake2p::{self, ProverSecrets, Spake2pError, Transcript, VerifierSecrets};
use crate::status::{StatusReport, StatusReportError};
use crate::tlv::{TlvElement, TlvError, TlvStructure, TlvValue};

/// Why a PASE handshake failed. Every failure is terminal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PaseError {
    /// A payload was malformed (includes PBKDF iterations outside `1_000..=100_000` and
    /// salts outside 16 to 32 bytes).
    #[error(transparent)]
    Payload(#[from] PayloadError),
    /// A status report was malformed.
    #[error(transparent)]
    StatusReport(#[from] StatusReportError),
    /// The SPAKE2+ exchange failed: an invalid share or a confirmation mismatch.
    #[error(transparent)]
    Spake2p(#[from] Spake2pError),
    /// The responder did not echo the initiator's random.
    #[error("PBKDFParamResponse does not echo the initiator random")]
    RandomMismatch,
    /// The responder omitted the PBKDF parameters the initiator asked for.
    #[error("PBKDFParamResponse carries no PBKDF parameters")]
    MissingPbkdfParameters,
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
    /// Session key derivation failed.
    #[error("session key derivation failed")]
    KeyDerivation,
    /// The handshake is already over.
    #[error("the handshake is over")]
    Finished,
}

impl PaseError {
    /// The status report to send the peer for this failure, if one should be sent.
    pub fn status_report(&self) -> Option<StatusReport> {
        match self {
            PaseError::PeerFailure { .. } | PaseError::Finished => None,
            _ => Some(StatusReport::invalid_parameter()),
        }
    }
}

/// A Secure Channel message to send on the unsecured session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaseMessage {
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

fn point_field(s: &TlvStructure, tag: u8) -> Result<P256Point, PaseError> {
    let bytes = s
        .context(tag)
        .ok_or(PayloadError::MissingField(tag))?
        .as_bytes()
        .ok_or(PayloadError::InvalidField(tag))?;
    P256Point::from_uncompressed(bytes).map_err(|_| PaseError::Spake2p(Spake2pError::InvalidShare))
}

fn mac_field(s: &TlvStructure, tag: u8) -> Result<[u8; 32], PayloadError> {
    s.context(tag)
        .ok_or(PayloadError::MissingField(tag))?
        .as_bytes()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or(PayloadError::InvalidField(tag))
}

fn finish(structure: Result<TlvStructure, TlvError>) -> Vec<u8> {
    TlvElement::anonymous(TlvValue::Structure(structure.unwrap_or_default())).to_bytes()
}

/// `Pake1`: the prover's share `pA` (`X`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pake1 {
    /// `pA`, a validated point.
    pub pa: P256Point,
}

impl Pake1 {
    /// Parses the payload; `pA` must be a valid, non-identity P-256 point.
    pub fn decode(payload: &[u8]) -> Result<Self, PaseError> {
        let s = structure_of(payload)?;
        Ok(Pake1 {
            pa: point_field(&s, 1)?,
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        finish(TlvStructure::new().with_context(1, TlvValue::Bytes(self.pa.to_bytes().to_vec())))
    }
}

/// `Pake2`: the verifier's share `pB` (`Y`) and confirmation `cB`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pake2 {
    /// `pB`, a validated point.
    pub pb: P256Point,
    /// `cB`.
    pub cb: [u8; 32],
}

impl Pake2 {
    /// Parses the payload; `pB` must be a valid, non-identity P-256 point.
    pub fn decode(payload: &[u8]) -> Result<Self, PaseError> {
        let s = structure_of(payload)?;
        Ok(Pake2 {
            pb: point_field(&s, 1)?,
            cb: mac_field(&s, 2)?,
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        finish(
            TlvStructure::new()
                .with_context(1, TlvValue::Bytes(self.pb.to_bytes().to_vec()))
                .and_then(|s| s.with_context(2, TlvValue::Bytes(self.cb.to_vec()))),
        )
    }
}

/// `Pake3`: the prover's confirmation `cA`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pake3 {
    /// `cA`.
    pub ca: [u8; 32],
}

impl Pake3 {
    /// Parses the payload.
    pub fn decode(payload: &[u8]) -> Result<Self, PaseError> {
        let s = structure_of(payload)?;
        Ok(Pake3 {
            ca: mac_field(&s, 1)?,
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        finish(TlvStructure::new().with_context(1, TlvValue::Bytes(self.ca.to_vec())))
    }
}

/// An established PASE session, as either side sees it.
#[derive(Debug)]
pub struct PaseSession {
    /// The session keys.
    pub keys: SessionKeys,
    /// The session id this side allocated.
    pub local_session_id: SecureSessionId,
    /// The session id the peer allocated.
    pub peer_session_id: SecureSessionId,
    /// The peer's MRP parameters, if it sent any.
    pub peer_parameters: Option<SessionParameters>,
    /// Which side this is.
    pub role: SessionRole,
}

impl PaseSession {
    fn from_ke(
        ke: &PakeKey,
        local_session_id: SecureSessionId,
        peer_session_id: SecureSessionId,
        peer_parameters: Option<SessionParameters>,
        role: SessionRole,
    ) -> Result<Self, PaseError> {
        let keys = SessionKeys::derive(ke.expose_secret(), &[]).ok_or(PaseError::KeyDerivation)?;
        Ok(PaseSession {
            keys,
            local_session_id,
            peer_session_id,
            peer_parameters,
            role,
        })
    }

    /// The secure session (random initial send counter, unspecified node ids in the nonce).
    pub fn into_secure_session<R: CryptoRng + ?Sized>(self, rng: &mut R) -> SecureSession {
        let identity = SessionIdentity {
            local_session_id: self.local_session_id,
            peer_session_id: self.peer_session_id,
            local_node: NonceNodeId::UNSPECIFIED,
            peer_node: NonceNodeId::UNSPECIFIED,
        };
        SecureSession::new(self.role, self.keys, identity, rng)
    }
}

/// The prover before anything is sent.
#[derive(Debug)]
pub struct ProverInit {
    passcode: Passcode,
    local_session_id: SecureSessionId,
    session_parameters: Option<SessionParameters>,
}

/// The prover waiting for `PBKDFParamResponse`.
#[derive(Debug)]
pub struct AwaitPbkdfResponse {
    passcode: Passcode,
    local_session_id: SecureSessionId,
    request: PbkdfParamRequest,
    request_bytes: Vec<u8>,
}

/// The prover waiting for `Pake2`.
#[derive(Debug)]
pub struct AwaitPake2 {
    prover: spake2p::Prover,
    local_session_id: SecureSessionId,
    peer_session_id: SecureSessionId,
    peer_parameters: Option<SessionParameters>,
}

/// The prover waiting for the device's status report.
#[derive(Debug)]
pub struct AwaitStatus {
    ke: PakeKey,
    local_session_id: SecureSessionId,
    peer_session_id: SecureSessionId,
    peer_parameters: Option<SessionParameters>,
}

impl ProverInit {
    /// A prover for `passcode`, allocating `local_session_id` for the new session.
    pub fn new(
        passcode: Passcode,
        local_session_id: SecureSessionId,
        session_parameters: Option<SessionParameters>,
    ) -> Self {
        ProverInit {
            passcode,
            local_session_id,
            session_parameters,
        }
    }

    /// Emits `PBKDFParamRequest` (asking the device for its PBKDF parameters).
    pub fn start<R: CryptoRng + ?Sized>(self, rng: &mut R) -> (AwaitPbkdfResponse, PaseMessage) {
        let mut initiator_random: Random32 = [0; 32];
        rng.fill_bytes(&mut initiator_random);
        let request = PbkdfParamRequest {
            initiator_random,
            initiator_session_id: self.local_session_id,
            passcode_id: 0,
            has_pbkdf_parameters: false,
            session_parameters: self.session_parameters,
        };
        let request_bytes = request.encode();
        let message = PaseMessage {
            opcode: SecureChannelOpcode::PbkdfParamRequest,
            payload: request_bytes.clone(),
        };
        let next = AwaitPbkdfResponse {
            passcode: self.passcode,
            local_session_id: self.local_session_id,
            request,
            request_bytes,
        };
        (next, message)
    }
}

impl AwaitPbkdfResponse {
    /// The request that was sent.
    pub fn request(&self) -> &PbkdfParamRequest {
        &self.request
    }

    /// Parses `PBKDFParamResponse`, derives `w0` and `w1`, and emits `Pake1`.
    pub fn on_pbkdf_param_response<R: CryptoRng + ?Sized>(
        self,
        payload: &[u8],
        rng: &mut R,
    ) -> Result<(AwaitPake2, PaseMessage), PaseError> {
        let response = PbkdfParamResponse::decode(payload)?;
        if response.initiator_random != self.request.initiator_random {
            return Err(PaseError::RandomMismatch);
        }
        let params: PbkdfParameters = response
            .pbkdf_parameters
            .ok_or(PaseError::MissingPbkdfParameters)?;
        let secrets = ProverSecrets::derive(self.passcode, &params.salt, params.iterations);
        let transcript = Transcript::pase(&self.request_bytes, payload);
        let prover = spake2p::Prover::start(transcript, secrets, rng)?;
        let pake1 = Pake1 {
            pa: prover.share().clone(),
        };
        let message = PaseMessage {
            opcode: SecureChannelOpcode::PasePake1,
            payload: pake1.encode(),
        };
        Ok((
            AwaitPake2 {
                prover,
                local_session_id: self.local_session_id,
                peer_session_id: response.responder_session_id,
                peer_parameters: response.session_parameters,
            },
            message,
        ))
    }
}

impl AwaitPake2 {
    /// Parses `Pake2`, checks `cB` in constant time, and emits `Pake3`.
    pub fn on_pake2(self, payload: &[u8]) -> Result<(AwaitStatus, PaseMessage), PaseError> {
        let pake2 = Pake2::decode(payload)?;
        let finished = self.prover.finish(&pake2.pb)?;
        let ke = finished.verify_peer(&pake2.cb)?;
        let pake3 = Pake3 {
            ca: finished.confirmation(),
        };
        let message = PaseMessage {
            opcode: SecureChannelOpcode::PasePake3,
            payload: pake3.encode(),
        };
        Ok((
            AwaitStatus {
                ke,
                local_session_id: self.local_session_id,
                peer_session_id: self.peer_session_id,
                peer_parameters: self.peer_parameters,
            },
            message,
        ))
    }
}

impl AwaitStatus {
    /// Parses the device's status report: success yields the session, anything else fails.
    pub fn on_status_report(self, payload: &[u8]) -> Result<PaseSession, PaseError> {
        let report = StatusReport::decode(payload)?;
        if !report.is_session_establishment_success() {
            return Err(PaseError::PeerFailure {
                general: report.general.get(),
                protocol_code: report.protocol_code,
            });
        }
        PaseSession::from_ke(
            &self.ke,
            self.local_session_id,
            self.peer_session_id,
            self.peer_parameters,
            SessionRole::Initiator,
        )
    }
}

/// The prover as one value, for a reducer.
#[derive(Debug)]
pub enum PaseHandshake {
    /// Nothing sent yet.
    Init(ProverInit),
    /// `PBKDFParamRequest` sent.
    AwaitPbkdfResponse(Box<AwaitPbkdfResponse>),
    /// `Pake1` sent.
    AwaitPake2(Box<AwaitPake2>),
    /// `Pake3` sent.
    AwaitStatus(Box<AwaitStatus>),
    /// The session is established.
    Established(Box<PaseSession>),
    /// The handshake failed.
    Failed(PaseError),
}

fn expect(expected: SecureChannelOpcode, got: SecureChannelOpcode) -> Result<(), PaseError> {
    if expected == got {
        Ok(())
    } else {
        Err(PaseError::UnexpectedMessage {
            expected: expected.byte(),
            got: got.byte(),
        })
    }
}

impl PaseHandshake {
    /// A new prover.
    pub fn new(
        passcode: Passcode,
        local_session_id: SecureSessionId,
        session_parameters: Option<SessionParameters>,
    ) -> Self {
        PaseHandshake::Init(ProverInit::new(
            passcode,
            local_session_id,
            session_parameters,
        ))
    }

    /// Advances on `input` (`None` to start). Returns the next state and the message to
    /// send, if any. On failure the message is the status report for the peer.
    pub fn step<R: CryptoRng + ?Sized>(
        self,
        input: Option<(SecureChannelOpcode, &[u8])>,
        rng: &mut R,
    ) -> (PaseHandshake, Option<PaseMessage>) {
        let result = match (self, input) {
            (PaseHandshake::Init(init), None) => {
                let (next, message) = init.start(rng);
                Ok((
                    PaseHandshake::AwaitPbkdfResponse(Box::new(next)),
                    Some(message),
                ))
            }
            (PaseHandshake::AwaitPbkdfResponse(state), Some((opcode, payload))) => {
                expect(SecureChannelOpcode::PbkdfParamResponse, opcode).and_then(|()| {
                    state
                        .on_pbkdf_param_response(payload, rng)
                        .map(|(next, m)| (PaseHandshake::AwaitPake2(Box::new(next)), Some(m)))
                })
            }
            (PaseHandshake::AwaitPake2(state), Some((opcode, payload))) => {
                expect(SecureChannelOpcode::PasePake2, opcode).and_then(|()| {
                    state
                        .on_pake2(payload)
                        .map(|(next, m)| (PaseHandshake::AwaitStatus(Box::new(next)), Some(m)))
                })
            }
            (PaseHandshake::AwaitStatus(state), Some((opcode, payload))) => {
                expect(SecureChannelOpcode::StatusReport, opcode).and_then(|()| {
                    state
                        .on_status_report(payload)
                        .map(|session| (PaseHandshake::Established(Box::new(session)), None))
                })
            }
            (PaseHandshake::Failed(error), _) => Err(error),
            (PaseHandshake::Established(_), _) => Err(PaseError::Finished),
            (_, None) => Err(PaseError::Finished),
            (PaseHandshake::Init(_), Some((opcode, _))) => Err(PaseError::UnexpectedMessage {
                expected: SecureChannelOpcode::PbkdfParamRequest.byte(),
                got: opcode.byte(),
            }),
        };
        match result {
            Ok(next) => next,
            Err(error) => {
                let report = error.status_report().map(|r| PaseMessage {
                    opcode: SecureChannelOpcode::StatusReport,
                    payload: r.encode(),
                });
                (PaseHandshake::Failed(error), report)
            }
        }
    }
}

/// The device side of PASE (the SPAKE2+ verifier), waiting for `PBKDFParamRequest`.
#[derive(Debug)]
pub struct PaseVerifier {
    secrets: VerifierSecrets,
    pbkdf: PbkdfParameters,
    local_session_id: SecureSessionId,
    session_parameters: Option<SessionParameters>,
}

/// The verifier waiting for `Pake1`.
#[derive(Debug)]
pub struct VerifierAwaitPake1 {
    secrets: VerifierSecrets,
    transcript: Transcript,
    local_session_id: SecureSessionId,
    peer_session_id: SecureSessionId,
    peer_parameters: Option<SessionParameters>,
}

/// The verifier waiting for `Pake3`.
#[derive(Debug)]
pub struct VerifierAwaitPake3 {
    finished: spake2p::VerifierFinished,
    local_session_id: SecureSessionId,
    peer_session_id: SecureSessionId,
    peer_parameters: Option<SessionParameters>,
}

impl PaseVerifier {
    /// A verifier holding the device's verifier record and PBKDF parameters.
    pub fn new(
        secrets: VerifierSecrets,
        pbkdf: PbkdfParameters,
        local_session_id: SecureSessionId,
        session_parameters: Option<SessionParameters>,
    ) -> Self {
        PaseVerifier {
            secrets,
            pbkdf,
            local_session_id,
            session_parameters,
        }
    }

    /// Answers `PBKDFParamRequest` with `PBKDFParamResponse`.
    pub fn on_pbkdf_param_request<R: CryptoRng + ?Sized>(
        self,
        payload: &[u8],
        rng: &mut R,
    ) -> Result<(VerifierAwaitPake1, PaseMessage), PaseError> {
        let request = PbkdfParamRequest::decode(payload)?;
        let mut responder_random: Random32 = [0; 32];
        rng.fill_bytes(&mut responder_random);
        let response = PbkdfParamResponse {
            initiator_random: request.initiator_random,
            responder_random,
            responder_session_id: self.local_session_id,
            pbkdf_parameters: (!request.has_pbkdf_parameters).then(|| self.pbkdf.clone()),
            session_parameters: self.session_parameters,
        };
        let response_bytes = response.encode();
        let transcript = Transcript::pase(payload, &response_bytes);
        Ok((
            VerifierAwaitPake1 {
                secrets: self.secrets,
                transcript,
                local_session_id: self.local_session_id,
                peer_session_id: request.initiator_session_id,
                peer_parameters: request.session_parameters,
            },
            PaseMessage {
                opcode: SecureChannelOpcode::PbkdfParamResponse,
                payload: response_bytes,
            },
        ))
    }
}

impl VerifierAwaitPake1 {
    /// Answers `Pake1` with `Pake2`.
    pub fn on_pake1<R: CryptoRng + ?Sized>(
        self,
        payload: &[u8],
        rng: &mut R,
    ) -> Result<(VerifierAwaitPake3, PaseMessage), PaseError> {
        let pake1 = Pake1::decode(payload)?;
        let verifier = spake2p::Verifier::start(self.transcript, self.secrets, rng)?;
        let pb = verifier.share().clone();
        let finished = verifier.finish(&pake1.pa)?;
        let pake2 = Pake2 {
            pb,
            cb: finished.confirmation(),
        };
        Ok((
            VerifierAwaitPake3 {
                finished,
                local_session_id: self.local_session_id,
                peer_session_id: self.peer_session_id,
                peer_parameters: self.peer_parameters,
            },
            PaseMessage {
                opcode: SecureChannelOpcode::PasePake2,
                payload: pake2.encode(),
            },
        ))
    }
}

impl VerifierAwaitPake3 {
    /// Checks `cA`; on success returns the session and the success status report.
    pub fn on_pake3(self, payload: &[u8]) -> Result<(PaseSession, PaseMessage), PaseError> {
        let pake3 = Pake3::decode(payload)?;
        let ke = self.finished.verify_peer(&pake3.ca)?;
        let session = PaseSession::from_ke(
            &ke,
            self.local_session_id,
            self.peer_session_id,
            self.peer_parameters,
            SessionRole::Responder,
        )?;
        Ok((
            session,
            PaseMessage {
                opcode: SecureChannelOpcode::StatusReport,
                payload: StatusReport::session_establishment_success().encode(),
            },
        ))
    }
}
