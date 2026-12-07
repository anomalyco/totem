//! Secured unicast messages (Matter Core Specification 4.7 and 4.6.5): AES-128-CCM framing,
//! send counters and the receive replay window.
//!
//! A secured datagram is the plain message header, then the encrypted protocol header and
//! payload, then a 16-byte MIC:
//!
//! ```text
//! message header (AAD) || AES-128-CCM(protocol header || payload) || MIC(16)
//! nonce = security_flags(1) || message_counter(4, LE) || source_node_id(8, LE)
//! ```
//!
//! The whole message header, extensions included, is the associated data, so a flipped
//! header bit fails authentication. Counters are checked against the replay window before
//! decryption (cheap rejection) but only committed after the MIC verifies, so forged
//! datagrams can never move the window.

use aes::Aes128;
use ccm::aead::{Aead, KeyInit, Payload};
use ccm::consts::{U13, U16};
use ccm::Ccm;
use rand_core::CryptoRng;

use crate::ids::{MessageCounter, NodeId, SecureSessionId, SessionId};
use crate::message::{Addressing, FrameError, MessageHeader, ProtocolHeader};
use crate::secret::{Aes128Key, SessionKeys};

type Aes128Ccm = Ccm<Aes128, U16, U13>;

/// Length of the CCM message integrity check.
pub const MIC_LEN: usize = 16;
/// Length of the CCM nonce.
pub const NONCE_LEN: usize = 13;
/// Number of counters behind the highest seen that the replay window remembers.
pub const REPLAY_WINDOW: u32 = 32;
/// Largest initial send counter (`2^28`), per section 4.6.1.1.
pub const MAX_INITIAL_COUNTER: u32 = 1 << 28;

/// Why a secured message could not be sealed or opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecureError {
    /// The header did not parse.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// Session id 0 is the unsecured session; it is never encrypted.
    #[error("session id 0 carries no encryption")]
    UnsecuredSession,
    /// Group sessions are not handled by this layer.
    #[error("group sessions are not supported")]
    GroupSession,
    /// Too short to hold a protocol header and a MIC.
    #[error("secured message shorter than its MIC")]
    Truncated,
    /// The MIC did not verify: wrong key, wrong nonce, or tampered header or ciphertext.
    #[error("message authentication failed")]
    AuthenticationFailed,
    /// Encryption failed inside AES-CCM (only for absurd message sizes).
    #[error("message too large to encrypt")]
    EncryptionFailed,
    /// A message for another session id.
    #[error("message addressed to session {0}, not this session")]
    WrongSession(u16),
    /// The replay window refused the counter.
    #[error(transparent)]
    Replay(#[from] ReplayError),
    /// The send counter reached `u32::MAX`; the session must be re-established.
    #[error("send counter exhausted; re-establish the session")]
    CounterExhausted,
}

/// The node id bound into a secured message nonce: the sender's operational node id for
/// CASE, and the unspecified node id (0) for PASE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NonceNodeId(u64);

impl NonceNodeId {
    /// The unspecified node id used by PASE sessions.
    pub const UNSPECIFIED: NonceNodeId = NonceNodeId(0);

    /// The raw value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl From<NodeId> for NonceNodeId {
    fn from(id: NodeId) -> Self {
        NonceNodeId(id.get())
    }
}

/// The 13-byte CCM nonce: `security_flags || counter (LE) || source node id (LE)`.
pub fn nonce(security_flags: u8, counter: MessageCounter, source: NonceNodeId) -> [u8; NONCE_LEN] {
    let mut out = [0u8; NONCE_LEN];
    let (flags, rest) = out.split_at_mut(1);
    let (ctr, node) = rest.split_at_mut(4);
    flags.copy_from_slice(&[security_flags]);
    ctr.copy_from_slice(&counter.get().to_le_bytes());
    node.copy_from_slice(&source.get().to_le_bytes());
    out
}

fn cipher(key: &Aes128Key) -> Aes128Ccm {
    Aes128Ccm::new(key.expose_secret().into())
}

/// A secured message in the clear: what was sealed, or what a datagram opened to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecuredMessage {
    /// The message header (sent in the clear, authenticated as AAD).
    pub header: MessageHeader,
    /// The protocol header (encrypted).
    pub protocol: ProtocolHeader,
    /// The application payload (encrypted).
    pub payload: Vec<u8>,
}

impl SecuredMessage {
    /// Encrypts and authenticates the message under `key`, binding `source` into the nonce.
    pub fn seal(&self, key: &Aes128Key, source: NonceNodeId) -> Result<Vec<u8>, SecureError> {
        match self.header.addressing {
            Addressing::Group { .. } => return Err(SecureError::GroupSession),
            Addressing::Unicast { session_id, .. } if session_id.is_unsecured() => {
                return Err(SecureError::UnsecuredSession)
            }
            Addressing::Unicast { .. } => {}
        }
        let aad = self.header.to_bytes();
        let mut plaintext = Vec::new();
        self.protocol.encode(&mut plaintext);
        plaintext.extend_from_slice(&self.payload);
        let nonce = nonce(self.header.security_flags(), self.header.counter, source);
        let sealed = cipher(key)
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| SecureError::EncryptionFailed)?;
        let mut out = aad;
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Authenticates and decrypts a datagram under `key`, with `source` (the sender's node
    /// id) in the nonce. Nothing is returned unless the MIC verifies.
    pub fn open(
        datagram: &[u8],
        key: &Aes128Key,
        source: NonceNodeId,
    ) -> Result<Self, SecureError> {
        let (header, rest) = MessageHeader::decode(datagram)?;
        match header.addressing {
            Addressing::Group { .. } => return Err(SecureError::GroupSession),
            Addressing::Unicast { session_id, .. } if session_id.is_unsecured() => {
                return Err(SecureError::UnsecuredSession)
            }
            Addressing::Unicast { .. } => {}
        }
        if rest.len() < MIC_LEN {
            return Err(SecureError::Truncated);
        }
        let header_len = datagram
            .len()
            .checked_sub(rest.len())
            .ok_or(SecureError::Truncated)?;
        let aad = datagram.get(..header_len).ok_or(SecureError::Truncated)?;
        let nonce = nonce(header.security_flags(), header.counter, source);
        let plaintext = cipher(key)
            .decrypt((&nonce).into(), Payload { msg: rest, aad })
            .map_err(|_| SecureError::AuthenticationFailed)?;
        let (protocol, payload) = ProtocolHeader::decode(&plaintext)?;
        Ok(SecuredMessage {
            header,
            protocol,
            payload: payload.to_vec(),
        })
    }
}

/// Why the replay window refused a counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReplayError {
    /// This counter was already received.
    #[error("message counter {0} is a duplicate")]
    Duplicate(u32),
    /// This counter is older than the window remembers, so it cannot be told apart from a
    /// replay and is refused.
    #[error("message counter {0} is behind the replay window")]
    BehindWindow(u32),
}

/// A counter the window has checked and found fresh. Only [`ReplayWindow::commit`]
/// consumes it, so the window can only advance for counters that passed the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a fresh counter must be committed once its message authenticates"]
pub struct FreshCounter(MessageCounter);

impl FreshCounter {
    /// The counter.
    pub fn counter(self) -> MessageCounter {
        self.0
    }
}

/// The receive state for one peer on a secure unicast session (section 4.6.5.1): the
/// highest counter seen and a bitmap of the 32 counters before it.
///
/// Before the first message the window is unsynchronized and trusts the first counter it
/// sees, as the specification does for a new session. Encrypted unicast counters never roll
/// over (the sender re-establishes the session instead), so there is no wrap-around
/// acceptance here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayWindow {
    max: Option<u32>,
    /// Bit `k` set means counter `max - 1 - k` was received.
    seen: u32,
}

impl ReplayWindow {
    /// A window that has not seen any message yet.
    pub const fn new() -> Self {
        ReplayWindow { max: None, seen: 0 }
    }

    /// A window already synchronized to `max` (as if `max` had been received).
    pub const fn synchronized(max: MessageCounter) -> Self {
        ReplayWindow {
            max: Some(max.get()),
            seen: 0,
        }
    }

    /// The highest counter accepted so far.
    pub fn max_counter(&self) -> Option<MessageCounter> {
        self.max.map(MessageCounter::new)
    }

    /// Checks `counter` without changing the window.
    pub fn check(&self, counter: MessageCounter) -> Result<FreshCounter, ReplayError> {
        let raw = counter.get();
        let Some(max) = self.max else {
            return Ok(FreshCounter(counter));
        };
        if raw > max {
            return Ok(FreshCounter(counter));
        }
        let behind = max.wrapping_sub(raw);
        if behind == 0 {
            return Err(ReplayError::Duplicate(raw));
        }
        if behind > REPLAY_WINDOW {
            return Err(ReplayError::BehindWindow(raw));
        }
        let bit = 1u32.checked_shl(behind.wrapping_sub(1)).unwrap_or(0);
        if self.seen & bit != 0 {
            Err(ReplayError::Duplicate(raw))
        } else {
            Ok(FreshCounter(counter))
        }
    }

    /// Records a checked counter as received.
    pub fn commit(&mut self, fresh: FreshCounter) {
        let raw = fresh.0.get();
        match self.max {
            None => {
                self.max = Some(raw);
                self.seen = 0;
            }
            Some(max) if raw > max => {
                let ahead = raw.wrapping_sub(max);
                // Shift the old bitmap back by `ahead`, then mark the old max at offset
                // `ahead` (bit `ahead - 1`). A jump past the window clears everything.
                let shifted = self.seen.checked_shl(ahead).unwrap_or(0);
                let old_max_bit = 1u32.checked_shl(ahead.wrapping_sub(1)).unwrap_or(0);
                self.seen = shifted | old_max_bit;
                self.max = Some(raw);
            }
            Some(max) => {
                let behind = max.wrapping_sub(raw);
                if (1..=REPLAY_WINDOW).contains(&behind) {
                    self.seen |= 1u32.checked_shl(behind.wrapping_sub(1)).unwrap_or(0);
                }
            }
        }
    }

    /// Checks and commits in one step, for callers that have already authenticated the
    /// message.
    pub fn accept(&mut self, counter: MessageCounter) -> Result<(), ReplayError> {
        let fresh = self.check(counter)?;
        self.commit(fresh);
        Ok(())
    }
}

/// The send counter of one secure session. Starts at a random value in `1..=2^28` and
/// refuses to wrap: an exhausted counter ends the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendCounter {
    next: Option<u32>,
}

impl SendCounter {
    /// A counter starting at a random value in `1..=2^28`.
    pub fn random<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let raw = rng.next_u32() & (MAX_INITIAL_COUNTER - 1);
        SendCounter {
            next: Some(raw.saturating_add(1)),
        }
    }

    /// A counter whose next value is `first` (restored state and fixtures).
    pub const fn starting_at(first: MessageCounter) -> Self {
        SendCounter {
            next: Some(first.get()),
        }
    }

    /// The counter for the next message, advancing the state.
    pub fn next_counter(&mut self) -> Result<MessageCounter, SecureError> {
        let current = self.next.ok_or(SecureError::CounterExhausted)?;
        self.next = current.checked_add(1);
        Ok(MessageCounter::new(current))
    }
}

/// Which side of the handshake this node played. The initiator sends with I2R and
/// receives with R2I; the responder the other way round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    /// Sent the first handshake message (a commissioner, for PASE).
    Initiator,
    /// Answered it (the device, for PASE).
    Responder,
}

/// Identifiers of an established secure session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionIdentity {
    /// The session id this node allocated; peers address messages to it.
    pub local_session_id: SecureSessionId,
    /// The session id the peer allocated; this node addresses messages to it.
    pub peer_session_id: SecureSessionId,
    /// This node's id in the nonce (unspecified for PASE).
    pub local_node: NonceNodeId,
    /// The peer's id in the nonce (unspecified for PASE).
    pub peer_node: NonceNodeId,
}

/// One established secure unicast session: keys, counters and the replay window.
#[derive(Debug)]
pub struct SecureSession {
    role: SessionRole,
    keys: SessionKeys,
    identity: SessionIdentity,
    send: SendCounter,
    replay: ReplayWindow,
}

impl SecureSession {
    /// A session with a random initial send counter.
    pub fn new<R: CryptoRng + ?Sized>(
        role: SessionRole,
        keys: SessionKeys,
        identity: SessionIdentity,
        rng: &mut R,
    ) -> Self {
        Self::with_counter(role, keys, identity, SendCounter::random(rng))
    }

    /// A session with a given send counter.
    pub fn with_counter(
        role: SessionRole,
        keys: SessionKeys,
        identity: SessionIdentity,
        send: SendCounter,
    ) -> Self {
        SecureSession {
            role,
            keys,
            identity,
            send,
            replay: ReplayWindow::new(),
        }
    }

    /// The session's identifiers.
    pub fn identity(&self) -> SessionIdentity {
        self.identity
    }

    /// The derived keys (the attestation challenge is needed during commissioning).
    pub fn keys(&self) -> &SessionKeys {
        &self.keys
    }

    fn send_key(&self) -> &Aes128Key {
        match self.role {
            SessionRole::Initiator => self.keys.i2r(),
            SessionRole::Responder => self.keys.r2i(),
        }
    }

    fn receive_key(&self) -> &Aes128Key {
        match self.role {
            SessionRole::Initiator => self.keys.r2i(),
            SessionRole::Responder => self.keys.i2r(),
        }
    }

    /// Seals `payload` for the peer with the next send counter.
    pub fn seal(
        &mut self,
        protocol: &ProtocolHeader,
        payload: &[u8],
    ) -> Result<Vec<u8>, SecureError> {
        let counter = self.send.next_counter()?;
        let message = SecuredMessage {
            header: MessageHeader {
                addressing: Addressing::Unicast {
                    session_id: SessionId::from(self.identity.peer_session_id),
                    source: None,
                    destination: None,
                },
                control: false,
                counter,
                extensions: None,
            },
            protocol: protocol.clone(),
            payload: payload.to_vec(),
        };
        message.seal(self.send_key(), self.identity.local_node)
    }

    /// Opens a datagram from the peer: right session, fresh counter, valid MIC. The replay
    /// window only advances once all three hold.
    pub fn open(&mut self, datagram: &[u8]) -> Result<SecuredMessage, SecureError> {
        let (header, _) = MessageHeader::decode(datagram)?;
        let session_id = header.addressing.session_id();
        if session_id != SessionId::from(self.identity.local_session_id) {
            return Err(SecureError::WrongSession(session_id.get()));
        }
        let fresh = self.replay.check(header.counter)?;
        let message = SecuredMessage::open(datagram, self.receive_key(), self.identity.peer_node)?;
        self.replay.commit(fresh);
        Ok(message)
    }
}
