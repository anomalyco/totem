//! Message framing (Matter Core Specification 4.4): the message header, the protocol header,
//! and the unsecured message used for PASE and CASE handshakes.
//!
//! Layout, all integers little-endian:
//!
//! ```text
//! message header:  flags(1) session_id(2) security_flags(1) counter(4)
//!                  [source_node_id(8)] [destination node(8) | group(2)]
//!                  [extensions_len(2) extensions]
//! protocol header: exchange_flags(1) opcode(1) exchange_id(2) [vendor_id(2)] protocol_id(2)
//!                  [acknowledged_counter(4)] [secured_extensions_len(2) extensions]
//! ```
//!
//! Optional fields are `Option`s in the types, and the presence flags are derived from them
//! on encode, so a header whose flags disagree with its fields cannot be built.

use crate::ids::{ExchangeId, GroupId, IdError, MessageCounter, SessionId, VendorId, WireNodeId};
use crate::wire::Reader;

/// Why bytes are not a valid Matter frame.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// The input ended inside a header.
    #[error("frame ends inside a header")]
    Truncated,
    /// A message header version other than 0.
    #[error("message version {0} is not supported")]
    UnsupportedVersion(u8),
    /// Destination size `0b11` is reserved.
    #[error("reserved destination size")]
    ReservedDestinationSize,
    /// Session types 2 and 3 are reserved.
    #[error("reserved session type {0}")]
    ReservedSessionType(u8),
    /// Privacy-obfuscated headers are not handled in this release.
    #[error("privacy-obfuscated message headers are not supported")]
    PrivacyUnsupported,
    /// A group message without a source node id or without a group destination.
    #[error("group message must carry a source node id and a group destination")]
    MalformedGroupAddressing,
    /// A unicast message addressed to a group.
    #[error("unicast message addressed to a group")]
    UnicastToGroup,
    /// A node or group id of zero.
    #[error(transparent)]
    Id(#[from] IdError),
    /// An unsecured message on a secure session, or with group or control flags.
    #[error("not an unsecured unicast message")]
    NotUnsecured,
    /// An extension block longer than 65535 bytes.
    #[error("extension block of {0} bytes exceeds 65535")]
    ExtensionsTooLong(usize),
}

/// A message or secured extension block (at most 65535 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extensions(Vec<u8>);

impl Extensions {
    /// Wraps an extension block, rejecting one too long for its length field.
    pub fn new(bytes: Vec<u8>) -> Result<Self, FrameError> {
        if u16::try_from(bytes.len()).is_err() {
            return Err(FrameError::ExtensionsTooLong(bytes.len()));
        }
        Ok(Extensions(bytes))
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FrameError> {
        let len = r.u16_le().ok_or(FrameError::Truncated)?;
        let bytes = r.take(usize::from(len)).ok_or(FrameError::Truncated)?;
        Ok(Extensions(bytes.to_vec()))
    }

    fn encode(&self, out: &mut Vec<u8>) {
        let len = u16::try_from(self.0.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(self.0.get(..usize::from(len)).unwrap_or_default());
    }
}

/// Who a message is from and to, shaped by the session type so that group messages always
/// have a source and a group destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Addressing {
    /// A unicast session (including the unsecured session, id 0).
    Unicast {
        /// The session id.
        session_id: SessionId,
        /// Optional source node id.
        source: Option<WireNodeId>,
        /// Optional destination node id.
        destination: Option<WireNodeId>,
    },
    /// A group session.
    Group {
        /// The group session id.
        session_id: SessionId,
        /// The sender.
        source: WireNodeId,
        /// The destination group.
        group: GroupId,
    },
}

impl Addressing {
    /// The session id.
    pub fn session_id(&self) -> SessionId {
        match self {
            Addressing::Unicast { session_id, .. } | Addressing::Group { session_id, .. } => {
                *session_id
            }
        }
    }
}

/// The message header (section 4.4.1), without the privacy obfuscation layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageHeader {
    /// Session and node addressing.
    pub addressing: Addressing,
    /// The C flag: this is a control message (for example message counter sync).
    pub control: bool,
    /// The message counter.
    pub counter: MessageCounter,
    /// The message extensions block, when the MX flag is set.
    pub extensions: Option<Extensions>,
}

const MSG_FLAG_SOURCE: u8 = 0x04;
const MSG_DSIZ_MASK: u8 = 0x03;
const MSG_DSIZ_NODE: u8 = 0x01;
const MSG_DSIZ_GROUP: u8 = 0x02;
const SEC_FLAG_PRIVACY: u8 = 0x80;
const SEC_FLAG_CONTROL: u8 = 0x40;
const SEC_FLAG_EXTENSIONS: u8 = 0x20;
const SEC_SESSION_TYPE_MASK: u8 = 0x03;
const SESSION_TYPE_UNICAST: u8 = 0;
const SESSION_TYPE_GROUP: u8 = 1;

impl MessageHeader {
    /// Decodes a message header, returning it and the bytes after it (the protocol header
    /// and payload, encrypted for a secure session).
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), FrameError> {
        let mut r = Reader::new(bytes);
        let flags = r.u8().ok_or(FrameError::Truncated)?;
        let version = flags.wrapping_shr(4);
        if version != 0 {
            return Err(FrameError::UnsupportedVersion(version));
        }
        let session_id = SessionId::new(r.u16_le().ok_or(FrameError::Truncated)?);
        let security = r.u8().ok_or(FrameError::Truncated)?;
        if security & SEC_FLAG_PRIVACY != 0 {
            return Err(FrameError::PrivacyUnsupported);
        }
        let counter = MessageCounter::new(r.u32_le().ok_or(FrameError::Truncated)?);

        let source = if flags & MSG_FLAG_SOURCE != 0 {
            Some(WireNodeId::new(r.u64_le().ok_or(FrameError::Truncated)?)?)
        } else {
            None
        };
        enum Dest {
            None,
            Node(WireNodeId),
            Group(GroupId),
        }
        let destination = match flags & MSG_DSIZ_MASK {
            0 => Dest::None,
            MSG_DSIZ_NODE => Dest::Node(WireNodeId::new(r.u64_le().ok_or(FrameError::Truncated)?)?),
            MSG_DSIZ_GROUP => Dest::Group(GroupId::new(r.u16_le().ok_or(FrameError::Truncated)?)?),
            _ => return Err(FrameError::ReservedDestinationSize),
        };
        let addressing = match security & SEC_SESSION_TYPE_MASK {
            SESSION_TYPE_UNICAST => Addressing::Unicast {
                session_id,
                source,
                destination: match destination {
                    Dest::None => None,
                    Dest::Node(n) => Some(n),
                    Dest::Group(_) => return Err(FrameError::UnicastToGroup),
                },
            },
            SESSION_TYPE_GROUP => match (source, destination) {
                (Some(source), Dest::Group(group)) => Addressing::Group {
                    session_id,
                    source,
                    group,
                },
                _ => return Err(FrameError::MalformedGroupAddressing),
            },
            other => return Err(FrameError::ReservedSessionType(other)),
        };
        let extensions = if security & SEC_FLAG_EXTENSIONS != 0 {
            Some(Extensions::decode(&mut r)?)
        } else {
            None
        };
        let header = MessageHeader {
            addressing,
            control: security & SEC_FLAG_CONTROL != 0,
            counter,
            extensions,
        };
        Ok((header, r.rest()))
    }

    /// The security flags octet this header encodes to: session type, the C flag and the MX
    /// flag. The P (privacy) flag is never set, since obfuscated headers are not produced.
    /// Secured messages bind this octet into their nonce.
    pub fn security_flags(&self) -> u8 {
        let mut security = match self.addressing {
            Addressing::Unicast { .. } => SESSION_TYPE_UNICAST,
            Addressing::Group { .. } => SESSION_TYPE_GROUP,
        };
        if self.control {
            security |= SEC_FLAG_CONTROL;
        }
        if self.extensions.is_some() {
            security |= SEC_FLAG_EXTENSIONS;
        }
        security
    }

    /// Encodes the header into a new buffer.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    /// Encodes the header, appending to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let (session_id, source, dest_flag) = match self.addressing {
            Addressing::Unicast {
                session_id,
                source,
                destination,
            } => (
                session_id,
                source,
                if destination.is_some() {
                    MSG_DSIZ_NODE
                } else {
                    0
                },
            ),
            Addressing::Group {
                session_id, source, ..
            } => (session_id, Some(source), MSG_DSIZ_GROUP),
        };
        let mut flags = dest_flag;
        if source.is_some() {
            flags |= MSG_FLAG_SOURCE;
        }
        let security = self.security_flags();
        out.push(flags);
        out.extend_from_slice(&session_id.get().to_le_bytes());
        out.push(security);
        out.extend_from_slice(&self.counter.get().to_le_bytes());
        if let Some(source) = source {
            out.extend_from_slice(&source.get().to_le_bytes());
        }
        match self.addressing {
            Addressing::Unicast {
                destination: Some(d),
                ..
            } => out.extend_from_slice(&d.get().to_le_bytes()),
            Addressing::Group { group, .. } => out.extend_from_slice(&group.get().to_le_bytes()),
            Addressing::Unicast {
                destination: None, ..
            } => {}
        }
        if let Some(ext) = &self.extensions {
            ext.encode(out);
        }
    }
}

/// A protocol: a vendor (absent for the Matter standard protocols) and a protocol id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProtocolId {
    /// The protocol's vendor, present when the V flag is set.
    pub vendor: Option<VendorId>,
    /// The protocol id within that vendor.
    pub id: u16,
}

impl ProtocolId {
    /// Secure Channel (PASE, CASE, MRP standalone acks, status reports).
    pub const SECURE_CHANNEL: ProtocolId = ProtocolId::standard(0x0000);
    /// Interaction Model.
    pub const INTERACTION_MODEL: ProtocolId = ProtocolId::standard(0x0001);
    /// Bulk Data Exchange.
    pub const BDX: ProtocolId = ProtocolId::standard(0x0002);
    /// User Directed Commissioning.
    pub const USER_DIRECTED_COMMISSIONING: ProtocolId = ProtocolId::standard(0x0003);

    /// A Matter standard protocol.
    pub const fn standard(id: u16) -> Self {
        ProtocolId { vendor: None, id }
    }
}

/// The protocol header (section 4.4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolHeader {
    /// The I flag: the sender initiated this exchange.
    pub initiator: bool,
    /// The R flag: the sender wants an MRP acknowledgement.
    pub needs_ack: bool,
    /// The acknowledged message counter, present when the A flag is set.
    pub ack_counter: Option<MessageCounter>,
    /// The opcode within [`ProtocolHeader::protocol`].
    pub opcode: u8,
    /// The exchange id.
    pub exchange_id: ExchangeId,
    /// The protocol.
    pub protocol: ProtocolId,
    /// The secured extensions block, when the SX flag is set.
    pub secured_extensions: Option<Extensions>,
}

const EX_FLAG_INITIATOR: u8 = 0x01;
const EX_FLAG_ACK: u8 = 0x02;
const EX_FLAG_RELIABLE: u8 = 0x04;
const EX_FLAG_SECURED_EXTENSIONS: u8 = 0x08;
const EX_FLAG_VENDOR: u8 = 0x10;

impl ProtocolHeader {
    /// Decodes a protocol header, returning it and the application payload after it.
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), FrameError> {
        let mut r = Reader::new(bytes);
        let flags = r.u8().ok_or(FrameError::Truncated)?;
        let opcode = r.u8().ok_or(FrameError::Truncated)?;
        let exchange_id = ExchangeId::new(r.u16_le().ok_or(FrameError::Truncated)?);
        let vendor = if flags & EX_FLAG_VENDOR != 0 {
            Some(VendorId::new(r.u16_le().ok_or(FrameError::Truncated)?))
        } else {
            None
        };
        let id = r.u16_le().ok_or(FrameError::Truncated)?;
        let ack_counter = if flags & EX_FLAG_ACK != 0 {
            Some(MessageCounter::new(
                r.u32_le().ok_or(FrameError::Truncated)?,
            ))
        } else {
            None
        };
        let secured_extensions = if flags & EX_FLAG_SECURED_EXTENSIONS != 0 {
            Some(Extensions::decode(&mut r)?)
        } else {
            None
        };
        let header = ProtocolHeader {
            initiator: flags & EX_FLAG_INITIATOR != 0,
            needs_ack: flags & EX_FLAG_RELIABLE != 0,
            ack_counter,
            opcode,
            exchange_id,
            protocol: ProtocolId { vendor, id },
            secured_extensions,
        };
        Ok((header, r.rest()))
    }

    /// Encodes the header, appending to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut flags = 0u8;
        if self.initiator {
            flags |= EX_FLAG_INITIATOR;
        }
        if self.ack_counter.is_some() {
            flags |= EX_FLAG_ACK;
        }
        if self.needs_ack {
            flags |= EX_FLAG_RELIABLE;
        }
        if self.secured_extensions.is_some() {
            flags |= EX_FLAG_SECURED_EXTENSIONS;
        }
        if self.protocol.vendor.is_some() {
            flags |= EX_FLAG_VENDOR;
        }
        out.push(flags);
        out.push(self.opcode);
        out.extend_from_slice(&self.exchange_id.get().to_le_bytes());
        if let Some(vendor) = self.protocol.vendor {
            out.extend_from_slice(&vendor.get().to_le_bytes());
        }
        out.extend_from_slice(&self.protocol.id.to_le_bytes());
        if let Some(ack) = self.ack_counter {
            out.extend_from_slice(&ack.get().to_le_bytes());
        }
        if let Some(ext) = &self.secured_extensions {
            ext.encode(out);
        }
    }
}

/// A message on the unsecured session (session id 0, unicast, not a control message):
/// the framing PASE and CASE handshakes travel in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsecuredMessage {
    /// The message counter.
    pub counter: MessageCounter,
    /// The source node id. An initiator sets its ephemeral initiator node id here.
    pub source: Option<WireNodeId>,
    /// The destination node id. A responder echoes the initiator's ephemeral id here.
    pub destination: Option<WireNodeId>,
    /// The message extensions block, if any.
    pub extensions: Option<Extensions>,
    /// The protocol header.
    pub protocol: ProtocolHeader,
    /// The application payload (for PASE and CASE, one TLV structure).
    pub payload: Vec<u8>,
}

impl UnsecuredMessage {
    /// Decodes a whole datagram as an unsecured message.
    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        let (header, rest) = MessageHeader::decode(bytes)?;
        let (source, destination) = match header.addressing {
            Addressing::Unicast {
                session_id,
                source,
                destination,
            } if session_id.is_unsecured() && !header.control => (source, destination),
            _ => return Err(FrameError::NotUnsecured),
        };
        let (protocol, payload) = ProtocolHeader::decode(rest)?;
        Ok(UnsecuredMessage {
            counter: header.counter,
            source,
            destination,
            extensions: header.extensions,
            protocol,
            payload: payload.to_vec(),
        })
    }

    /// The message header this message is sent with.
    pub fn header(&self) -> MessageHeader {
        MessageHeader {
            addressing: Addressing::Unicast {
                session_id: SessionId::UNSECURED,
                source: self.source,
                destination: self.destination,
            },
            control: false,
            counter: self.counter,
            extensions: self.extensions.clone(),
        }
    }

    /// Encodes the whole datagram.
    pub fn encode(&self, out: &mut Vec<u8>) {
        self.header().encode(out);
        self.protocol.encode(out);
        out.extend_from_slice(&self.payload);
    }

    /// Encodes the whole datagram into a new buffer.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}
