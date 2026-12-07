//! One session with one peer, as the controller and the simulated node both drive it: MRP
//! reliability over either the unsecured session (PASE and CASE handshakes) or a secure
//! session (AES-128-CCM with the session keys).
//!
//! MRP owns message counters, acknowledgements and retransmission; this module only frames
//! and seals what MRP emits, and opens what arrives before MRP sees it. Duplicate detection
//! is MRP's receive window, so a retransmitted request is acknowledged again but never
//! delivered twice. A secured datagram is authenticated before MRP sees its counter, so a
//! forged datagram can never move the window.

use crate::clock::Instant;
use crate::ids::{MessageCounter, SecureSessionId, SessionId, WireNodeId};
use crate::message::{Addressing, FrameError, MessageHeader, ProtocolId, UnsecuredMessage};
use crate::mrp::{
    CounterPolicy, ExchangeKey, MrpAction, MrpConfig, MrpEngine, MrpError, MrpFrame, MrpInput,
    MrpParameters, OutboundMessage,
};
use crate::secret::{Aes128Key, SessionKeys};
use crate::secure_channel::SessionParameters;
use crate::secured::{SecureError, SecuredMessage, SessionIdentity, SessionRole};

/// Why a link refused a datagram or a send.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    /// The datagram did not frame.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// The datagram did not authenticate or the session is wrong.
    #[error(transparent)]
    Secure(#[from] SecureError),
    /// MRP refused the send.
    #[error(transparent)]
    Mrp(#[from] MrpError),
}

/// What the owner of a link must do after feeding it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinkEvent {
    /// Put these bytes on the wire to the peer.
    Datagram(Vec<u8>),
    /// A message for the application.
    Deliver(MrpFrame),
    /// A reliable message on this exchange went unacknowledged after every transmission.
    Failed(ExchangeKey),
}

#[derive(Debug)]
enum Security {
    Plain {
        source: Option<WireNodeId>,
        destination: Option<WireNodeId>,
    },
    Secured {
        role: SessionRole,
        keys: SessionKeys,
        identity: SessionIdentity,
    },
}

/// MRP over one session.
#[derive(Debug)]
pub(crate) struct Link {
    security: Security,
    mrp: MrpEngine,
}

/// The MRP timing a peer advertised, with spec defaults for what it left out.
pub(crate) fn peer_timing(parameters: Option<SessionParameters>) -> MrpParameters {
    let defaults = MrpParameters::default();
    match parameters {
        None => defaults,
        Some(p) => MrpParameters {
            idle_interval: p.idle_interval.unwrap_or(defaults.idle_interval),
            active_interval: p.active_interval.unwrap_or(defaults.active_interval),
            active_threshold: p.active_threshold.unwrap_or(defaults.active_threshold),
        },
    }
}

impl Link {
    /// The unsecured session, for a handshake. An initiator sets `source` (its ephemeral
    /// node id); a responder echoes it as `destination`.
    pub(crate) fn plain(
        source: Option<WireNodeId>,
        destination: Option<WireNodeId>,
        config: MrpConfig,
        first_counter: MessageCounter,
        jitter_seed: u64,
    ) -> Self {
        let config = MrpConfig {
            counter_policy: CounterPolicy::Unsecured,
            ..config
        };
        Link {
            security: Security::Plain {
                source,
                destination,
            },
            mrp: MrpEngine::new(config, first_counter, jitter_seed),
        }
    }

    /// A secure session.
    pub(crate) fn secured(
        role: SessionRole,
        keys: SessionKeys,
        identity: SessionIdentity,
        config: MrpConfig,
        first_counter: MessageCounter,
        jitter_seed: u64,
    ) -> Self {
        let config = MrpConfig {
            counter_policy: CounterPolicy::Secured,
            ..config
        };
        Link {
            security: Security::Secured {
                role,
                keys,
                identity,
            },
            mrp: MrpEngine::new(config, first_counter, jitter_seed),
        }
    }

    /// The session id this side allocated, for a secure session.
    pub(crate) fn local_session_id(&self) -> Option<SecureSessionId> {
        match &self.security {
            Security::Plain { .. } => None,
            Security::Secured { identity, .. } => Some(identity.local_session_id),
        }
    }

    /// The session keys, for a secure session (the attestation challenge lives there).
    pub(crate) fn keys(&self) -> Option<&SessionKeys> {
        match &self.security {
            Security::Plain { .. } => None,
            Security::Secured { keys, .. } => Some(keys),
        }
    }

    fn keys_for(role: SessionRole, keys: &SessionKeys, sending: bool) -> &Aes128Key {
        match (role, sending) {
            (SessionRole::Initiator, true) | (SessionRole::Responder, false) => keys.i2r(),
            (SessionRole::Initiator, false) | (SessionRole::Responder, true) => keys.r2i(),
        }
    }

    fn seal(&self, frame: MrpFrame) -> Result<Vec<u8>, LinkError> {
        match &self.security {
            Security::Plain {
                source,
                destination,
            } => Ok(UnsecuredMessage {
                counter: frame.counter,
                source: *source,
                destination: *destination,
                extensions: None,
                protocol: frame.header,
                payload: frame.payload,
            }
            .to_bytes()),
            Security::Secured {
                role,
                keys,
                identity,
            } => {
                let message = SecuredMessage {
                    header: MessageHeader {
                        addressing: Addressing::Unicast {
                            session_id: SessionId::from(identity.peer_session_id),
                            source: None,
                            destination: None,
                        },
                        control: false,
                        counter: frame.counter,
                        extensions: None,
                    },
                    protocol: frame.header,
                    payload: frame.payload,
                };
                Ok(message.seal(Self::keys_for(*role, keys, true), identity.local_node)?)
            }
        }
    }

    fn open(&self, datagram: &[u8]) -> Result<MrpFrame, LinkError> {
        match &self.security {
            Security::Plain { .. } => {
                let message = UnsecuredMessage::decode(datagram)?;
                Ok(MrpFrame {
                    counter: message.counter,
                    header: message.protocol,
                    payload: message.payload,
                })
            }
            Security::Secured {
                role,
                keys,
                identity,
            } => {
                let (header, _) = MessageHeader::decode(datagram)?;
                let session_id = header.addressing.session_id();
                if session_id != SessionId::from(identity.local_session_id) {
                    return Err(SecureError::WrongSession(session_id.get()).into());
                }
                let message = SecuredMessage::open(
                    datagram,
                    Self::keys_for(*role, keys, false),
                    identity.peer_node,
                )?;
                Ok(MrpFrame {
                    counter: message.header.counter,
                    header: message.protocol,
                    payload: message.payload,
                })
            }
        }
    }

    fn events(&self, actions: Vec<MrpAction>) -> Vec<LinkEvent> {
        let mut out = Vec::new();
        for action in actions {
            match action {
                MrpAction::Send(frame) => {
                    if let Ok(bytes) = self.seal(frame) {
                        out.push(LinkEvent::Datagram(bytes));
                    }
                }
                MrpAction::Deliver(frame) => out.push(LinkEvent::Deliver(frame)),
                MrpAction::Failed { exchange, .. } => out.push(LinkEvent::Failed(exchange)),
                MrpAction::ArmRetransmit { .. }
                | MrpAction::ArmStandaloneAck { .. }
                | MrpAction::Acknowledged { .. }
                | MrpAction::DuplicateDropped { .. }
                | MrpAction::StaleDropped { .. } => {}
            }
        }
        out
    }

    /// Sends one message on `exchange`, reliably (R flag) when `reliable`.
    pub(crate) fn send(
        &mut self,
        now: Instant,
        exchange: ExchangeKey,
        protocol: ProtocolId,
        opcode: u8,
        payload: Vec<u8>,
        reliable: bool,
    ) -> Result<Vec<Vec<u8>>, LinkError> {
        let actions = self.mrp.step(MrpInput::Send {
            now,
            message: OutboundMessage {
                exchange,
                protocol,
                opcode,
                reliable,
                payload,
            },
        })?;
        let mut out = Vec::new();
        for action in actions {
            if let MrpAction::Send(frame) = action {
                out.push(self.seal(frame)?);
            }
        }
        Ok(out)
    }

    /// Opens one datagram from the peer and feeds it to MRP.
    pub(crate) fn receive(
        &mut self,
        now: Instant,
        datagram: &[u8],
    ) -> Result<Vec<LinkEvent>, LinkError> {
        let frame = self.open(datagram)?;
        let actions = self.mrp.step(MrpInput::Receive { now, frame })?;
        Ok(self.events(actions))
    }

    /// Fires due retransmissions and standalone acknowledgements.
    pub(crate) fn tick(&mut self, now: Instant) -> Vec<LinkEvent> {
        match self.mrp.step(MrpInput::Tick { now }) {
            Ok(actions) => self.events(actions),
            Err(_) => Vec::new(),
        }
    }

    /// Ends `exchange`: any acknowledgement still owed goes out now.
    pub(crate) fn close_exchange(&mut self, exchange: ExchangeKey) -> Option<Vec<u8>> {
        let frame = self.mrp.flush_ack(exchange)?;
        self.seal(frame).ok()
    }

    /// Gives up on `exchange`: no more retransmissions.
    pub(crate) fn abandon(&mut self, exchange: ExchangeKey) {
        self.mrp.abandon(exchange);
    }

    /// The earliest time [`Link::tick`] has work to do.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.mrp.next_deadline()
    }
}
