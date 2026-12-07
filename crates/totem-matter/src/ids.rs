//! Narrow identifier types used on the Matter wire.
//!
//! Each type can only hold a value the specification allows, so code that receives one never
//! re-checks it.

use core::fmt;
use core::num::{NonZeroU16, NonZeroU64};
use core::str::FromStr;

use crate::wire::parse_hex_u64_exact16;

/// Why a raw number or string is not a valid identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// Zero is the Unspecified Node ID and never names a node.
    #[error("node id 0 is the unspecified node id")]
    ZeroNodeId,
    /// The value is outside the operational node id range `0x1..=0xFFFF_FFEF_FFFF_FFFF`.
    #[error("node id {0:#018X} is not an operational node id")]
    NotOperationalNodeId(u64),
    /// Fabric id zero is reserved.
    #[error("fabric id 0 is reserved")]
    ZeroFabricId,
    /// Group id zero is the null group.
    #[error("group id 0 is the null group")]
    ZeroGroupId,
    /// Session id zero is the unsecured session and cannot name a secure session.
    #[error("session id 0 is the unsecured session")]
    ZeroSecureSessionId,
    /// A hex identifier did not have the required number of digits, or had a non-hex digit.
    #[error("expected exactly 16 hex digits")]
    MalformedHex,
}

/// A CSA-assigned vendor identifier. Every 16-bit value is a well-formed vendor id; the test
/// vendor ids are `0xFFF1..=0xFFF4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VendorId(u16);

impl VendorId {
    /// The Matter standard vendor id, used for spec-defined protocols.
    pub const MATTER_STANDARD: VendorId = VendorId(0x0000);

    /// Wraps a raw vendor id.
    pub const fn new(raw: u16) -> Self {
        VendorId(raw)
    }

    /// The raw vendor id.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// True for the four vendor ids reserved for testing.
    pub const fn is_test_vendor(self) -> bool {
        matches!(self.0, 0xFFF1..=0xFFF4)
    }
}

/// A vendor-assigned product identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProductId(u16);

impl ProductId {
    /// Wraps a raw product id.
    pub const fn new(raw: u16) -> Self {
        ProductId(raw)
    }

    /// The raw product id.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// An operational node id: non-zero and inside `0x0000_0000_0000_0001..=0xFFFF_FFEF_FFFF_FFFF`.
/// Group, temporary, PAKE and CASE-authenticated-tag ranges are excluded.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(NonZeroU64);

impl NodeId {
    /// The largest operational node id.
    pub const MAX_OPERATIONAL: u64 = 0xFFFF_FFEF_FFFF_FFFF;

    /// Parses a raw node id.
    pub const fn new(raw: u64) -> Result<Self, IdError> {
        if raw > Self::MAX_OPERATIONAL {
            return Err(IdError::NotOperationalNodeId(raw));
        }
        match NonZeroU64::new(raw) {
            Some(v) => Ok(NodeId(v)),
            None => Err(IdError::ZeroNodeId),
        }
    }

    /// The raw node id.
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({:016X})", self.get())
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016X}", self.get())
    }
}

impl FromStr for NodeId {
    type Err = IdError;

    /// Parses the 16-hex-digit form used in operational instance names.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        NodeId::new(parse_hex_u64_exact16(text).ok_or(IdError::MalformedHex)?)
    }
}

impl From<NodeId> for WireNodeId {
    fn from(id: NodeId) -> Self {
        WireNodeId(id.0)
    }
}

/// Any non-zero node id as it appears in a message header's source or destination field.
///
/// Message headers may carry ids outside the operational range (for example temporary local
/// ids), so the header keeps the wider type and [`WireNodeId::operational`] narrows it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WireNodeId(NonZeroU64);

impl WireNodeId {
    /// Parses a raw header node id.
    pub const fn new(raw: u64) -> Result<Self, IdError> {
        match NonZeroU64::new(raw) {
            Some(v) => Ok(WireNodeId(v)),
            None => Err(IdError::ZeroNodeId),
        }
    }

    /// The raw node id.
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// This id as an operational node id, if it is one.
    pub const fn operational(self) -> Result<NodeId, IdError> {
        NodeId::new(self.0.get())
    }
}

impl fmt::Debug for WireNodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WireNodeId({:016X})", self.get())
    }
}

/// A fabric id. Zero is reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FabricId(NonZeroU64);

impl FabricId {
    /// Parses a raw fabric id.
    pub const fn new(raw: u64) -> Result<Self, IdError> {
        match NonZeroU64::new(raw) {
            Some(v) => Ok(FabricId(v)),
            None => Err(IdError::ZeroFabricId),
        }
    }

    /// The raw fabric id.
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// The 64-bit compressed fabric identifier that prefixes operational instance names.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompressedFabricId([u8; 8]);

impl CompressedFabricId {
    /// Wraps the eight bytes, most significant first.
    pub const fn from_bytes(bytes: [u8; 8]) -> Self {
        CompressedFabricId(bytes)
    }

    /// The eight bytes, most significant first.
    pub const fn to_bytes(self) -> [u8; 8] {
        self.0
    }
}

impl fmt::Debug for CompressedFabricId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CompressedFabricId({self})")
    }
}

impl fmt::Display for CompressedFabricId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016X}", u64::from_be_bytes(self.0))
    }
}

impl FromStr for CompressedFabricId {
    type Err = IdError;

    /// Parses exactly 16 hex digits.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let value = parse_hex_u64_exact16(text).ok_or(IdError::MalformedHex)?;
        Ok(CompressedFabricId(value.to_be_bytes()))
    }
}

/// A session id as carried in the message header. Zero is the unsecured session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(u16);

impl SessionId {
    /// The unsecured session used for PASE and CASE handshakes.
    pub const UNSECURED: SessionId = SessionId(0);

    /// Wraps a raw session id.
    pub const fn new(raw: u16) -> Self {
        SessionId(raw)
    }

    /// The raw session id.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// True for the unsecured session.
    pub const fn is_unsecured(self) -> bool {
        self.0 == 0
    }
}

impl From<SecureSessionId> for SessionId {
    fn from(id: SecureSessionId) -> Self {
        SessionId(id.get())
    }
}

/// A session id that names a secure session, so it is never zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecureSessionId(NonZeroU16);

impl SecureSessionId {
    /// Parses a raw secure session id.
    pub const fn new(raw: u16) -> Result<Self, IdError> {
        match NonZeroU16::new(raw) {
            Some(v) => Ok(SecureSessionId(v)),
            None => Err(IdError::ZeroSecureSessionId),
        }
    }

    /// The raw session id.
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

/// A 32-bit message counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageCounter(u32);

impl MessageCounter {
    /// Wraps a raw counter.
    pub const fn new(raw: u32) -> Self {
        MessageCounter(raw)
    }

    /// The raw counter.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The next counter, wrapping at `u32::MAX`.
    pub const fn next(self) -> Self {
        MessageCounter(self.0.wrapping_add(1))
    }
}

/// A 16-bit exchange id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExchangeId(u16);

impl ExchangeId {
    /// Wraps a raw exchange id.
    pub const fn new(raw: u16) -> Self {
        ExchangeId(raw)
    }

    /// The raw exchange id.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// A group id. Zero is the null group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupId(NonZeroU16);

impl GroupId {
    /// Parses a raw group id.
    pub const fn new(raw: u16) -> Result<Self, IdError> {
        match NonZeroU16::new(raw) {
            Some(v) => Ok(GroupId(v)),
            None => Err(IdError::ZeroGroupId),
        }
    }

    /// The raw group id.
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}
