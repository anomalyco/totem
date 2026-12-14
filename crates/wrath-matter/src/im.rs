//! The Interaction Model (Matter Core Specification chapters 8 and 10): the TLV messages a
//! controller exchanges with a node to read, write, invoke and subscribe, plus the two
//! guards a hub needs against a peer that is wrong or hostile:
//!
//! * [`ReportAssembler`] joins a chunked `ReportData` sequence (including list attributes
//!   split into "append" items) under hard caps on chunks and items, so a peer that never
//!   stops sending cannot grow the hub's memory without bound.
//! * [`AttributeCache`] keeps the last value and data version per cluster instance and
//!   refuses a report whose data version is older than the one it holds, so a late or
//!   replayed report never regresses state.
//!
//! Timed interactions are a typestate: an [`InvokeRequest`] or [`WriteRequest`] with the
//! `TimedRequest` flag can only be built from a [`TimedWindow`], which only exists after the
//! node accepted a [`TimedRequest`] and only until its timeout (on the caller's clock).
//!
//! Every message is one anonymous TLV structure carrying the Interaction Model revision at
//! context tag `0xFF`. Paths (`AttributePathIB`, `CommandPathIB`, ...) are TLV lists.

use core::num::NonZeroU16;
use std::collections::BTreeMap;

use crate::clock::Instant;
use crate::tlv::{TlvError, TlvStructure, TlvTag, TlvValue};

/// The Interaction Model revision this crate speaks (Matter 1.4).
pub const INTERACTION_MODEL_REVISION: u8 = 12;
/// Context tag of the revision member in every IM message.
pub const REVISION_TAG: u8 = 0xFF;

macro_rules! data_model_id {
    ($(#[$doc:meta])* $name:ident, $raw:ty) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name($raw);

        impl $name {
            /// Wraps a raw id.
            pub const fn new(raw: $raw) -> Self {
                $name(raw)
            }

            /// The raw id.
            pub const fn get(self) -> $raw {
                self.0
            }
        }
    };
}

data_model_id!(
    /// An endpoint on a node.
    EndpointId,
    u16
);
data_model_id!(
    /// A cluster id (standard or manufacturer-specific).
    ClusterId,
    u32
);
data_model_id!(
    /// An attribute id within a cluster.
    AttributeId,
    u32
);
data_model_id!(
    /// A command id within a cluster.
    CommandId,
    u32
);
data_model_id!(
    /// An event id within a cluster.
    EventId,
    u32
);
data_model_id!(
    /// A subscription id the node assigned.
    SubscriptionId,
    u32
);

/// A cluster instance's data version. It increases (wrapping) whenever any attribute of the
/// cluster instance changes, so it orders reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataVersion(u32);

impl DataVersion {
    /// Wraps a raw data version.
    pub const fn new(raw: u32) -> Self {
        DataVersion(raw)
    }

    /// The raw data version.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// True when `self` is strictly older than `current`, comparing as serial numbers
    /// (RFC 1982) so the order survives the wrap from `u32::MAX` to 0.
    pub const fn is_older_than(self, current: DataVersion) -> bool {
        let ahead = current.0.wrapping_sub(self.0);
        ahead != 0 && ahead < 0x8000_0000
    }
}

/// Why a field could not be read from a TLV structure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FieldError {
    /// The bytes are not TLV.
    #[error(transparent)]
    Tlv(#[from] TlvError),
    /// The payload is not a structure.
    #[error("payload is not a TLV structure")]
    NotAStructure,
    /// A required member is missing.
    #[error("required member {0} is missing")]
    Missing(u8),
    /// A member has the wrong type or is out of range.
    #[error("member {0} has the wrong type or is out of range")]
    Invalid(u8),
}

/// Bounds-checked readers over a TLV structure, shared with the cluster codecs.
pub(crate) mod field {
    use super::FieldError;
    use crate::tlv::{TlvElement, TlvError, TlvStructure, TlvValue};

    pub(crate) fn structure_of(bytes: &[u8]) -> Result<TlvStructure, FieldError> {
        match TlvElement::decode(bytes)?.value {
            TlvValue::Structure(s) => Ok(s),
            _ => Err(FieldError::NotAStructure),
        }
    }

    pub(crate) fn as_structure(v: &TlvValue, tag: u8) -> Result<&TlvStructure, FieldError> {
        v.as_structure().ok_or(FieldError::Invalid(tag))
    }

    pub(crate) fn required(s: &TlvStructure, tag: u8) -> Result<&TlvValue, FieldError> {
        s.context(tag).ok_or(FieldError::Missing(tag))
    }

    pub(crate) fn uint<T: TryFrom<u64>>(v: &TlvValue, tag: u8) -> Result<T, FieldError> {
        v.as_u64()
            .and_then(|n| T::try_from(n).ok())
            .ok_or(FieldError::Invalid(tag))
    }

    pub(crate) fn required_uint<T: TryFrom<u64>>(
        s: &TlvStructure,
        tag: u8,
    ) -> Result<T, FieldError> {
        uint(required(s, tag)?, tag)
    }

    pub(crate) fn optional_uint<T: TryFrom<u64>>(
        s: &TlvStructure,
        tag: u8,
    ) -> Result<Option<T>, FieldError> {
        s.context(tag).map(|v| uint(v, tag)).transpose()
    }

    pub(crate) fn required_bool(s: &TlvStructure, tag: u8) -> Result<bool, FieldError> {
        required(s, tag)?.as_bool().ok_or(FieldError::Invalid(tag))
    }

    pub(crate) fn optional_bool(s: &TlvStructure, tag: u8) -> Result<Option<bool>, FieldError> {
        s.context(tag)
            .map(|v| v.as_bool().ok_or(FieldError::Invalid(tag)))
            .transpose()
    }

    pub(crate) fn required_bytes(s: &TlvStructure, tag: u8) -> Result<&[u8], FieldError> {
        required(s, tag)?.as_bytes().ok_or(FieldError::Invalid(tag))
    }

    pub(crate) fn optional_bytes(s: &TlvStructure, tag: u8) -> Result<Option<&[u8]>, FieldError> {
        s.context(tag)
            .map(|v| v.as_bytes().ok_or(FieldError::Invalid(tag)))
            .transpose()
    }

    pub(crate) fn optional_str(s: &TlvStructure, tag: u8) -> Result<Option<&str>, FieldError> {
        s.context(tag)
            .map(|v| v.as_str().ok_or(FieldError::Invalid(tag)))
            .transpose()
    }

    pub(crate) fn array(v: &TlvValue, tag: u8) -> Result<&[TlvValue], FieldError> {
        match v {
            TlvValue::Array(items) => Ok(items),
            _ => Err(FieldError::Invalid(tag)),
        }
    }

    pub(crate) fn optional_array(s: &TlvStructure, tag: u8) -> Result<&[TlvValue], FieldError> {
        match s.context(tag) {
            Some(v) => array(v, tag),
            None => Ok(&[]),
        }
    }

    /// A path IB: a TLV list of unique context-tagged members, viewed as a structure.
    pub(crate) fn path_list(v: &TlvValue, tag: u8) -> Result<TlvStructure, FieldError> {
        match v {
            TlvValue::List(members) => {
                TlvStructure::from_members(members.clone()).map_err(|_| FieldError::Invalid(tag))
            }
            _ => Err(FieldError::Invalid(tag)),
        }
    }

    pub(crate) fn finish(structure: Result<TlvStructure, TlvError>) -> Vec<u8> {
        // Builders push distinct context tags, so `structure` is always `Ok`; an `Err` would
        // only produce an empty structure, which every peer refuses.
        TlvElement::anonymous(TlvValue::Structure(structure.unwrap_or_default())).to_bytes()
    }
}

use self::field::{
    array, as_structure, finish, optional_array, optional_bool, optional_uint, path_list, required,
    required_bool, required_uint, structure_of, uint,
};

/// Why an Interaction Model message was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImError {
    /// A member is missing or malformed.
    #[error(transparent)]
    Field(#[from] FieldError),
    /// A structure could not be built.
    #[error(transparent)]
    Tlv(#[from] TlvError),
    /// A path used tag compression, which this crate does not accept.
    #[error("path tag compression is not supported")]
    TagCompression,
    /// A report or write named a wildcard path where a concrete one is required.
    #[error("concrete attribute path required")]
    WildcardPath,
    /// A report carried no data version.
    #[error("attribute data without a data version")]
    MissingDataVersion,
    /// A list-append item arrived with no list to append to.
    #[error("list item for an attribute whose list was never reported")]
    OrphanListItem,
    /// The chunked report exceeded the chunk cap.
    #[error("report exceeds {0} chunks")]
    TooManyChunks(u32),
    /// The chunked report exceeded the attribute item cap.
    #[error("report exceeds {0} attribute items")]
    TooManyAttributes(usize),
    /// A chunk carried a different subscription id than the first.
    #[error("chunk subscription id differs from the first chunk")]
    SubscriptionMismatch,
    /// The minimum interval is above the maximum.
    #[error("subscription floor above ceiling")]
    IntervalOrder,
    /// The node did not accept the timed request.
    #[error("timed request refused with status {0:#04x}")]
    TimedRequestRefused(u8),
    /// The timed window closed before the action was built.
    #[error("timed interaction window expired")]
    TimedWindowExpired,
    /// A command that requires a timed interaction was submitted to an untimed invoke path.
    #[error("command {0:?} requires a timed interaction")]
    TimedInteractionRequired(CommandPath),
    /// A report or response arrived in the wrong shape (for example both or neither of
    /// data and status).
    #[error("report entry must carry exactly one of data or status (tag {0})")]
    AmbiguousEntry(u8),
}

/// Interaction Model opcodes (protocol id `0x0001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImOpcode {
    /// `StatusResponse`.
    StatusResponse,
    /// `ReadRequest`.
    ReadRequest,
    /// `SubscribeRequest`.
    SubscribeRequest,
    /// `SubscribeResponse`.
    SubscribeResponse,
    /// `ReportData`.
    ReportData,
    /// `WriteRequest`.
    WriteRequest,
    /// `WriteResponse`.
    WriteResponse,
    /// `InvokeRequest`.
    InvokeRequest,
    /// `InvokeResponse`.
    InvokeResponse,
    /// `TimedRequest`.
    TimedRequest,
}

impl ImOpcode {
    /// The opcode byte.
    pub const fn byte(self) -> u8 {
        match self {
            ImOpcode::StatusResponse => 0x01,
            ImOpcode::ReadRequest => 0x02,
            ImOpcode::SubscribeRequest => 0x03,
            ImOpcode::SubscribeResponse => 0x04,
            ImOpcode::ReportData => 0x05,
            ImOpcode::WriteRequest => 0x06,
            ImOpcode::WriteResponse => 0x07,
            ImOpcode::InvokeRequest => 0x08,
            ImOpcode::InvokeResponse => 0x09,
            ImOpcode::TimedRequest => 0x0A,
        }
    }

    /// The opcode for a byte, if known.
    pub const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0x01 => ImOpcode::StatusResponse,
            0x02 => ImOpcode::ReadRequest,
            0x03 => ImOpcode::SubscribeRequest,
            0x04 => ImOpcode::SubscribeResponse,
            0x05 => ImOpcode::ReportData,
            0x06 => ImOpcode::WriteRequest,
            0x07 => ImOpcode::WriteResponse,
            0x08 => ImOpcode::InvokeRequest,
            0x09 => ImOpcode::InvokeResponse,
            0x0A => ImOpcode::TimedRequest,
            _ => return None,
        })
    }
}

/// An Interaction Model status code (section 8.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ImStatus(u8);

impl ImStatus {
    /// Success.
    pub const SUCCESS: ImStatus = ImStatus(0x00);
    /// Generic failure.
    pub const FAILURE: ImStatus = ImStatus(0x01);
    /// The subscription id is not known.
    pub const INVALID_SUBSCRIPTION: ImStatus = ImStatus(0x7D);
    /// Access denied.
    pub const UNSUPPORTED_ACCESS: ImStatus = ImStatus(0x7E);
    /// No such endpoint.
    pub const UNSUPPORTED_ENDPOINT: ImStatus = ImStatus(0x7F);
    /// The action is malformed.
    pub const INVALID_ACTION: ImStatus = ImStatus(0x80);
    /// No such command.
    pub const UNSUPPORTED_COMMAND: ImStatus = ImStatus(0x81);
    /// The command fields are invalid.
    pub const INVALID_COMMAND: ImStatus = ImStatus(0x85);
    /// No such attribute.
    pub const UNSUPPORTED_ATTRIBUTE: ImStatus = ImStatus(0x86);
    /// A value is out of its constraints.
    pub const CONSTRAINT_ERROR: ImStatus = ImStatus(0x87);
    /// The attribute is not writable.
    pub const UNSUPPORTED_WRITE: ImStatus = ImStatus(0x88);
    /// Out of resources.
    pub const RESOURCE_EXHAUSTED: ImStatus = ImStatus(0x89);
    /// Not found.
    pub const NOT_FOUND: ImStatus = ImStatus(0x8B);
    /// The value has the wrong type.
    pub const INVALID_DATA_TYPE: ImStatus = ImStatus(0x8D);
    /// A data version filter or conditional write mismatched.
    pub const DATA_VERSION_MISMATCH: ImStatus = ImStatus(0x92);
    /// The interaction timed out.
    pub const TIMEOUT: ImStatus = ImStatus(0x94);
    /// Busy.
    pub const BUSY: ImStatus = ImStatus(0x9C);
    /// No such cluster on the endpoint.
    pub const UNSUPPORTED_CLUSTER: ImStatus = ImStatus(0xC3);
    /// The action must be preceded by a timed request.
    pub const NEEDS_TIMED_INTERACTION: ImStatus = ImStatus(0xC6);
    /// A timed action did not match the timed request (or arrived late).
    pub const TIMED_REQUEST_MISMATCH: ImStatus = ImStatus(0xC9);
    /// The command requires an armed fail-safe.
    pub const FAILSAFE_REQUIRED: ImStatus = ImStatus(0xCA);

    /// Wraps a raw code.
    pub const fn new(raw: u8) -> Self {
        ImStatus(raw)
    }

    /// The raw code.
    pub const fn get(self) -> u8 {
        self.0
    }

    /// True for success.
    pub const fn is_success(self) -> bool {
        self.0 == 0
    }
}

fn message(mut s: TlvStructure) -> Vec<u8> {
    let revised = s
        .push(
            TlvTag::Context(REVISION_TAG),
            TlvValue::UInt(u64::from(INTERACTION_MODEL_REVISION)),
        )
        .map(|()| s);
    finish(revised)
}

fn ctx(s: &mut TlvStructure, tag: u8, value: TlvValue) -> Result<(), TlvError> {
    s.push(TlvTag::Context(tag), value)
}

fn uint_value(v: impl Into<u64>) -> TlvValue {
    TlvValue::UInt(v.into())
}

fn list_value(s: TlvStructure) -> TlvValue {
    TlvValue::List(s.members().to_vec())
}

/// `ListIndex` in an attribute path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ListIndex {
    /// Null: the data is one item to append to the list.
    Append,
    /// A specific item.
    Index(u16),
}

/// `AttributePathIB`. Missing members are wildcards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AttributePath {
    /// The node (rarely present).
    pub node: Option<u64>,
    /// The endpoint, or every endpoint.
    pub endpoint: Option<EndpointId>,
    /// The cluster, or every cluster.
    pub cluster: Option<ClusterId>,
    /// The attribute, or every attribute.
    pub attribute: Option<AttributeId>,
    /// A list item, or the whole value.
    pub list_index: Option<ListIndex>,
    /// `WildcardPathFlags`.
    pub wildcard_flags: Option<u32>,
}

/// An attribute path with every member present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConcreteAttributePath {
    /// The endpoint.
    pub endpoint: EndpointId,
    /// The cluster.
    pub cluster: ClusterId,
    /// The attribute.
    pub attribute: AttributeId,
}

impl From<ConcreteAttributePath> for AttributePath {
    fn from(p: ConcreteAttributePath) -> Self {
        AttributePath {
            endpoint: Some(p.endpoint),
            cluster: Some(p.cluster),
            attribute: Some(p.attribute),
            ..AttributePath::default()
        }
    }
}

impl AttributePath {
    /// Every attribute of every cluster on every endpoint.
    pub const fn wildcard() -> Self {
        AttributePath {
            node: None,
            endpoint: None,
            cluster: None,
            attribute: None,
            list_index: None,
            wildcard_flags: None,
        }
    }

    /// The concrete path, if no member is a wildcard.
    pub fn concrete(&self) -> Option<ConcreteAttributePath> {
        Some(ConcreteAttributePath {
            endpoint: self.endpoint?,
            cluster: self.cluster?,
            attribute: self.attribute?,
        })
    }

    fn decode(v: &TlvValue, tag: u8) -> Result<Self, ImError> {
        let s = path_list(v, tag)?;
        if optional_bool(&s, 0)? == Some(true) {
            return Err(ImError::TagCompression);
        }
        let list_index = match s.context(5) {
            None => None,
            Some(TlvValue::Null) => Some(ListIndex::Append),
            Some(v) => Some(ListIndex::Index(uint(v, 5)?)),
        };
        Ok(AttributePath {
            node: optional_uint(&s, 1)?,
            endpoint: optional_uint(&s, 2)?.map(EndpointId),
            cluster: optional_uint(&s, 3)?.map(ClusterId),
            attribute: optional_uint(&s, 4)?.map(AttributeId),
            list_index,
            wildcard_flags: optional_uint(&s, 6)?,
        })
    }

    fn encode(&self) -> Result<TlvValue, TlvError> {
        let mut s = TlvStructure::new();
        if let Some(n) = self.node {
            ctx(&mut s, 1, uint_value(n))?;
        }
        if let Some(e) = self.endpoint {
            ctx(&mut s, 2, uint_value(e.0))?;
        }
        if let Some(c) = self.cluster {
            ctx(&mut s, 3, uint_value(c.0))?;
        }
        if let Some(a) = self.attribute {
            ctx(&mut s, 4, uint_value(a.0))?;
        }
        match self.list_index {
            Some(ListIndex::Append) => ctx(&mut s, 5, TlvValue::Null)?,
            Some(ListIndex::Index(i)) => ctx(&mut s, 5, uint_value(i))?,
            None => {}
        }
        if let Some(f) = self.wildcard_flags {
            ctx(&mut s, 6, uint_value(f))?;
        }
        Ok(list_value(s))
    }
}

/// `EventPathIB`. Missing members are wildcards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct EventPath {
    /// The node.
    pub node: Option<u64>,
    /// The endpoint.
    pub endpoint: Option<EndpointId>,
    /// The cluster.
    pub cluster: Option<ClusterId>,
    /// The event.
    pub event: Option<EventId>,
    /// Report urgently.
    pub is_urgent: Option<bool>,
}

impl EventPath {
    fn decode(v: &TlvValue, tag: u8) -> Result<Self, ImError> {
        let s = path_list(v, tag)?;
        Ok(EventPath {
            node: optional_uint(&s, 0)?,
            endpoint: optional_uint(&s, 1)?.map(EndpointId),
            cluster: optional_uint(&s, 2)?.map(ClusterId),
            event: optional_uint(&s, 3)?.map(EventId),
            is_urgent: optional_bool(&s, 4)?,
        })
    }

    fn encode(&self) -> Result<TlvValue, TlvError> {
        let mut s = TlvStructure::new();
        if let Some(n) = self.node {
            ctx(&mut s, 0, uint_value(n))?;
        }
        if let Some(e) = self.endpoint {
            ctx(&mut s, 1, uint_value(e.0))?;
        }
        if let Some(c) = self.cluster {
            ctx(&mut s, 2, uint_value(c.0))?;
        }
        if let Some(e) = self.event {
            ctx(&mut s, 3, uint_value(e.0))?;
        }
        if let Some(u) = self.is_urgent {
            ctx(&mut s, 4, TlvValue::Bool(u))?;
        }
        Ok(list_value(s))
    }
}

/// `ClusterPathIB`: one cluster instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClusterPath {
    /// The endpoint.
    pub endpoint: EndpointId,
    /// The cluster.
    pub cluster: ClusterId,
}

impl ClusterPath {
    fn decode(v: &TlvValue, tag: u8) -> Result<Self, ImError> {
        let s = path_list(v, tag)?;
        Ok(ClusterPath {
            endpoint: EndpointId(required_uint(&s, 1)?),
            cluster: ClusterId(required_uint(&s, 2)?),
        })
    }

    fn encode(&self) -> Result<TlvValue, TlvError> {
        let mut s = TlvStructure::new();
        ctx(&mut s, 1, uint_value(self.endpoint.0))?;
        ctx(&mut s, 2, uint_value(self.cluster.0))?;
        Ok(list_value(s))
    }
}

/// `DataVersionFilterIB`: "skip this cluster instance if it is still at this version".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataVersionFilter {
    /// The cluster instance.
    pub path: ClusterPath,
    /// The version the client already holds.
    pub data_version: DataVersion,
}

impl DataVersionFilter {
    fn decode(v: &TlvValue, tag: u8) -> Result<Self, ImError> {
        let s = as_structure(v, tag)?;
        Ok(DataVersionFilter {
            path: ClusterPath::decode(required(s, 0)?, 0)?,
            data_version: DataVersion(required_uint(s, 1)?),
        })
    }

    fn encode(&self) -> Result<TlvValue, TlvError> {
        let mut s = TlvStructure::new();
        ctx(&mut s, 0, self.path.encode()?)?;
        ctx(&mut s, 1, uint_value(self.data_version.0))?;
        Ok(TlvValue::Structure(s))
    }
}

/// `StatusIB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusIb {
    /// The IM status.
    pub status: ImStatus,
    /// A cluster-specific status.
    pub cluster_status: Option<u8>,
}

impl StatusIb {
    /// Plain success.
    pub const SUCCESS: StatusIb = StatusIb {
        status: ImStatus::SUCCESS,
        cluster_status: None,
    };

    fn decode(v: &TlvValue, tag: u8) -> Result<Self, ImError> {
        let s = as_structure(v, tag)?;
        Ok(StatusIb {
            status: ImStatus(required_uint(s, 0)?),
            cluster_status: optional_uint(s, 1)?,
        })
    }

    fn encode(&self) -> Result<TlvValue, TlvError> {
        let mut s = TlvStructure::new();
        ctx(&mut s, 0, uint_value(self.status.0))?;
        if let Some(c) = self.cluster_status {
            ctx(&mut s, 1, uint_value(c))?;
        }
        Ok(TlvValue::Structure(s))
    }
}

/// `AttributeDataIB`: a value at a path, with the cluster instance's data version.
#[derive(Debug, Clone, PartialEq)]
pub struct AttributeData {
    /// The data version (always present in reports).
    pub data_version: Option<DataVersion>,
    /// The path.
    pub path: AttributePath,
    /// The value.
    pub data: TlvValue,
}

impl AttributeData {
    fn decode(v: &TlvValue, tag: u8) -> Result<Self, ImError> {
        let s = as_structure(v, tag)?;
        Ok(AttributeData {
            data_version: optional_uint(s, 0)?.map(DataVersion),
            path: AttributePath::decode(required(s, 1)?, 1)?,
            data: required(s, 2)?.clone(),
        })
    }

    fn encode(&self) -> Result<TlvValue, TlvError> {
        let mut s = TlvStructure::new();
        if let Some(v) = self.data_version {
            ctx(&mut s, 0, uint_value(v.0))?;
        }
        ctx(&mut s, 1, self.path.encode()?)?;
        ctx(&mut s, 2, self.data.clone())?;
        Ok(TlvValue::Structure(s))
    }
}

/// `AttributeStatusIB`: a per-path status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttributeStatus {
    /// The path.
    pub path: AttributePath,
    /// The status.
    pub status: StatusIb,
}

impl AttributeStatus {
    fn decode(v: &TlvValue, tag: u8) -> Result<Self, ImError> {
        let s = as_structure(v, tag)?;
        Ok(AttributeStatus {
            path: AttributePath::decode(required(s, 0)?, 0)?,
            status: StatusIb::decode(required(s, 1)?, 1)?,
        })
    }

    fn encode(&self) -> Result<TlvValue, TlvError> {
        let mut s = TlvStructure::new();
        ctx(&mut s, 0, self.path.encode()?)?;
        ctx(&mut s, 1, self.status.encode()?)?;
        Ok(TlvValue::Structure(s))
    }
}

/// `AttributeReportIB`: exactly one of a status or a value.
#[derive(Debug, Clone, PartialEq)]
pub enum AttributeReport {
    /// A per-path error.
    Status(AttributeStatus),
    /// A value.
    Data(AttributeData),
}

impl AttributeReport {
    fn decode(v: &TlvValue, tag: u8) -> Result<Self, ImError> {
        let s = as_structure(v, tag)?;
        match (s.context(0), s.context(1)) {
            (Some(status), None) => {
                Ok(AttributeReport::Status(AttributeStatus::decode(status, 0)?))
            }
            (None, Some(data)) => Ok(AttributeReport::Data(AttributeData::decode(data, 1)?)),
            _ => Err(ImError::AmbiguousEntry(tag)),
        }
    }

    fn encode(&self) -> Result<TlvValue, TlvError> {
        let mut s = TlvStructure::new();
        match self {
            AttributeReport::Status(st) => ctx(&mut s, 0, st.encode()?)?,
            AttributeReport::Data(d) => ctx(&mut s, 1, d.encode()?)?,
        }
        Ok(TlvValue::Structure(s))
    }
}

fn decode_array<T>(
    s: &TlvStructure,
    tag: u8,
    item: impl Fn(&TlvValue, u8) -> Result<T, ImError>,
) -> Result<Vec<T>, ImError> {
    optional_array(s, tag)?
        .iter()
        .map(|v| item(v, tag))
        .collect()
}

fn required_array<T>(
    s: &TlvStructure,
    tag: u8,
    item: impl Fn(&TlvValue, u8) -> Result<T, ImError>,
) -> Result<Vec<T>, ImError> {
    array(required(s, tag)?, tag)?
        .iter()
        .map(|v| item(v, tag))
        .collect()
}

fn encode_array<T>(
    s: &mut TlvStructure,
    tag: u8,
    items: &[T],
    item: impl Fn(&T) -> Result<TlvValue, TlvError>,
) -> Result<(), TlvError> {
    let values = items.iter().map(item).collect::<Result<Vec<_>, _>>()?;
    ctx(s, tag, TlvValue::Array(values))
}

fn encode_optional_array<T>(
    s: &mut TlvStructure,
    tag: u8,
    items: &[T],
    item: impl Fn(&T) -> Result<TlvValue, TlvError>,
) -> Result<(), TlvError> {
    if items.is_empty() {
        Ok(())
    } else {
        encode_array(s, tag, items, item)
    }
}

/// `StatusResponseMessage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusResponse {
    /// The status.
    pub status: ImStatus,
}

impl StatusResponse {
    /// Success: the acknowledgement a client sends after each `ReportData` chunk.
    pub const SUCCESS: StatusResponse = StatusResponse {
        status: ImStatus::SUCCESS,
    };

    /// Parses the payload.
    pub fn decode(payload: &[u8]) -> Result<Self, ImError> {
        let s = structure_of(payload)?;
        Ok(StatusResponse {
            status: ImStatus(required_uint(&s, 0)?),
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut s = TlvStructure::new();
        if ctx(&mut s, 0, uint_value(self.status.0)).is_err() {
            return message(TlvStructure::new());
        }
        message(s)
    }
}

/// `ReadRequestMessage`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReadRequest {
    /// Attribute paths (wildcards allowed).
    pub attribute_requests: Vec<AttributePath>,
    /// Event paths.
    pub event_requests: Vec<EventPath>,
    /// Fabric-filtered read.
    pub fabric_filtered: bool,
    /// Cluster instances the client already holds at a version.
    pub data_version_filters: Vec<DataVersionFilter>,
}

impl ReadRequest {
    /// Parses the payload.
    pub fn decode(payload: &[u8]) -> Result<Self, ImError> {
        let s = structure_of(payload)?;
        Ok(ReadRequest {
            attribute_requests: decode_array(&s, 0, AttributePath::decode)?,
            event_requests: decode_array(&s, 1, EventPath::decode)?,
            fabric_filtered: required_bool(&s, 3)?,
            data_version_filters: decode_array(&s, 4, DataVersionFilter::decode)?,
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            encode_optional_array(&mut s, 0, &self.attribute_requests, AttributePath::encode)?;
            encode_optional_array(&mut s, 1, &self.event_requests, EventPath::encode)?;
            ctx(&mut s, 3, TlvValue::Bool(self.fabric_filtered))?;
            encode_optional_array(
                &mut s,
                4,
                &self.data_version_filters,
                DataVersionFilter::encode,
            )?;
            Ok(s)
        };
        build().map(message).unwrap_or_default()
    }
}

/// `SubscribeRequestMessage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscribeRequest {
    /// Keep the client's other subscriptions.
    pub keep_subscriptions: bool,
    /// `MinIntervalFloor`, seconds.
    pub min_interval_floor_s: u16,
    /// `MaxIntervalCeiling`, seconds (never below the floor).
    pub max_interval_ceiling_s: u16,
    /// Attribute paths.
    pub attribute_requests: Vec<AttributePath>,
    /// Event paths.
    pub event_requests: Vec<EventPath>,
    /// Fabric-filtered.
    pub fabric_filtered: bool,
    /// Data version filters, so a resubscribe skips unchanged clusters.
    pub data_version_filters: Vec<DataVersionFilter>,
}

impl SubscribeRequest {
    /// Parses the payload; a floor above the ceiling is refused.
    pub fn decode(payload: &[u8]) -> Result<Self, ImError> {
        let s = structure_of(payload)?;
        let request = SubscribeRequest {
            keep_subscriptions: required_bool(&s, 0)?,
            min_interval_floor_s: required_uint(&s, 1)?,
            max_interval_ceiling_s: required_uint(&s, 2)?,
            attribute_requests: decode_array(&s, 3, AttributePath::decode)?,
            event_requests: decode_array(&s, 4, EventPath::decode)?,
            fabric_filtered: required_bool(&s, 7)?,
            data_version_filters: decode_array(&s, 8, DataVersionFilter::decode)?,
        };
        if request.min_interval_floor_s > request.max_interval_ceiling_s {
            return Err(ImError::IntervalOrder);
        }
        Ok(request)
    }

    /// Encodes the payload; a floor above the ceiling is refused.
    pub fn encode(&self) -> Result<Vec<u8>, ImError> {
        if self.min_interval_floor_s > self.max_interval_ceiling_s {
            return Err(ImError::IntervalOrder);
        }
        let mut s = TlvStructure::new();
        ctx(&mut s, 0, TlvValue::Bool(self.keep_subscriptions))?;
        ctx(&mut s, 1, uint_value(self.min_interval_floor_s))?;
        ctx(&mut s, 2, uint_value(self.max_interval_ceiling_s))?;
        encode_optional_array(&mut s, 3, &self.attribute_requests, AttributePath::encode)?;
        encode_optional_array(&mut s, 4, &self.event_requests, EventPath::encode)?;
        ctx(&mut s, 7, TlvValue::Bool(self.fabric_filtered))?;
        encode_optional_array(
            &mut s,
            8,
            &self.data_version_filters,
            DataVersionFilter::encode,
        )?;
        Ok(message(s))
    }
}

/// `SubscribeResponseMessage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscribeResponse {
    /// The subscription id.
    pub subscription_id: SubscriptionId,
    /// The negotiated maximum interval, seconds (drives the liveness timeout).
    pub max_interval_s: u16,
}

impl SubscribeResponse {
    /// Parses the payload.
    pub fn decode(payload: &[u8]) -> Result<Self, ImError> {
        let s = structure_of(payload)?;
        Ok(SubscribeResponse {
            subscription_id: SubscriptionId(required_uint(&s, 0)?),
            max_interval_s: required_uint(&s, 2)?,
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            ctx(&mut s, 0, uint_value(self.subscription_id.0))?;
            ctx(&mut s, 2, uint_value(self.max_interval_s))?;
            Ok(s)
        };
        build().map(message).unwrap_or_default()
    }
}

/// `ReportDataMessage`: one chunk.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ReportData {
    /// Present for subscription reports.
    pub subscription_id: Option<SubscriptionId>,
    /// Attribute values and statuses.
    pub attribute_reports: Vec<AttributeReport>,
    /// Event reports, kept as raw TLV.
    pub event_reports: Vec<TlvValue>,
    /// More chunks follow.
    pub more_chunked_messages: bool,
    /// The client must not send a status response.
    pub suppress_response: bool,
}

impl ReportData {
    /// Parses the payload.
    pub fn decode(payload: &[u8]) -> Result<Self, ImError> {
        let s = structure_of(payload)?;
        Ok(ReportData {
            subscription_id: optional_uint(&s, 0)?.map(SubscriptionId),
            attribute_reports: decode_array(&s, 1, AttributeReport::decode)?,
            event_reports: optional_array(&s, 2)?.to_vec(),
            more_chunked_messages: optional_bool(&s, 3)?.unwrap_or(false),
            suppress_response: optional_bool(&s, 4)?.unwrap_or(false),
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            if let Some(id) = self.subscription_id {
                ctx(&mut s, 0, uint_value(id.0))?;
            }
            encode_optional_array(&mut s, 1, &self.attribute_reports, AttributeReport::encode)?;
            if !self.event_reports.is_empty() {
                ctx(&mut s, 2, TlvValue::Array(self.event_reports.clone()))?;
            }
            if self.more_chunked_messages {
                ctx(&mut s, 3, TlvValue::Bool(true))?;
            }
            if self.suppress_response {
                ctx(&mut s, 4, TlvValue::Bool(true))?;
            }
            Ok(s)
        };
        build().map(message).unwrap_or_default()
    }

    /// True when the client must answer this chunk with [`StatusResponse::SUCCESS`].
    pub fn needs_status_response(&self) -> bool {
        !self.suppress_response
    }
}

/// `WriteRequestMessage`. Build one with [`WriteRequest::new`] (untimed) or
/// [`TimedWindow::write`] (timed).
#[derive(Debug, Clone, PartialEq)]
pub struct WriteRequest {
    suppress_response: bool,
    timed_request: bool,
    write_requests: Vec<AttributeData>,
    more_chunked_messages: bool,
}

impl WriteRequest {
    /// An untimed write. Every path must be concrete.
    pub fn new(writes: Vec<AttributeData>) -> Result<Self, ImError> {
        Self::build(writes, false)
    }

    fn build(writes: Vec<AttributeData>, timed: bool) -> Result<Self, ImError> {
        if writes.iter().any(|w| w.path.concrete().is_none()) {
            return Err(ImError::WildcardPath);
        }
        Ok(WriteRequest {
            suppress_response: false,
            timed_request: timed,
            write_requests: writes,
            more_chunked_messages: false,
        })
    }

    /// Asks the node not to answer.
    pub fn suppressing_response(mut self) -> Self {
        self.suppress_response = true;
        self
    }

    /// Whether this write is part of a timed interaction.
    pub fn is_timed(&self) -> bool {
        self.timed_request
    }

    /// The writes.
    pub fn writes(&self) -> &[AttributeData] {
        &self.write_requests
    }

    /// Whether the node should not answer.
    pub fn suppress_response(&self) -> bool {
        self.suppress_response
    }

    /// Whether more chunks follow.
    pub fn more_chunked_messages(&self) -> bool {
        self.more_chunked_messages
    }

    /// Parses the payload (as a node would).
    pub fn decode(payload: &[u8]) -> Result<Self, ImError> {
        let s = structure_of(payload)?;
        Ok(WriteRequest {
            suppress_response: optional_bool(&s, 0)?.unwrap_or(false),
            timed_request: required_bool(&s, 1)?,
            write_requests: required_array(&s, 2, AttributeData::decode)?,
            more_chunked_messages: optional_bool(&s, 3)?.unwrap_or(false),
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            if self.suppress_response {
                ctx(&mut s, 0, TlvValue::Bool(true))?;
            }
            ctx(&mut s, 1, TlvValue::Bool(self.timed_request))?;
            encode_array(&mut s, 2, &self.write_requests, AttributeData::encode)?;
            if self.more_chunked_messages {
                ctx(&mut s, 3, TlvValue::Bool(true))?;
            }
            Ok(s)
        };
        build().map(message).unwrap_or_default()
    }
}

/// `WriteResponseMessage`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WriteResponse {
    /// One status per written path.
    pub write_responses: Vec<AttributeStatus>,
}

impl WriteResponse {
    /// Parses the payload.
    pub fn decode(payload: &[u8]) -> Result<Self, ImError> {
        let s = structure_of(payload)?;
        Ok(WriteResponse {
            write_responses: required_array(&s, 0, AttributeStatus::decode)?,
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            encode_array(&mut s, 0, &self.write_responses, AttributeStatus::encode)?;
            Ok(s)
        };
        build().map(message).unwrap_or_default()
    }

    /// True when every path succeeded.
    pub fn all_succeeded(&self) -> bool {
        self.write_responses
            .iter()
            .all(|r| r.status.status.is_success())
    }
}

/// `CommandPathIB`: one command on one endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommandPath {
    /// The endpoint.
    pub endpoint: EndpointId,
    /// The cluster.
    pub cluster: ClusterId,
    /// The command.
    pub command: CommandId,
}

impl CommandPath {
    fn decode(v: &TlvValue, tag: u8) -> Result<Self, ImError> {
        let s = path_list(v, tag)?;
        Ok(CommandPath {
            endpoint: EndpointId(required_uint(&s, 0)?),
            cluster: ClusterId(required_uint(&s, 1)?),
            command: CommandId(required_uint(&s, 2)?),
        })
    }

    fn encode(&self) -> Result<TlvValue, TlvError> {
        let mut s = TlvStructure::new();
        ctx(&mut s, 0, uint_value(self.endpoint.0))?;
        ctx(&mut s, 1, uint_value(self.cluster.0))?;
        ctx(&mut s, 2, uint_value(self.command.0))?;
        Ok(list_value(s))
    }
}

/// `CommandDataIB`: a command (or a command response) with its fields.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandData {
    /// The path.
    pub path: CommandPath,
    /// The command fields structure (absent for commands with no fields).
    pub fields: Option<TlvStructure>,
    /// `Ref`, for batched invokes.
    pub command_ref: Option<u16>,
}

impl CommandData {
    fn decode(v: &TlvValue, tag: u8) -> Result<Self, ImError> {
        let s = as_structure(v, tag)?;
        Ok(CommandData {
            path: CommandPath::decode(required(s, 0)?, 0)?,
            fields: s
                .context(1)
                .map(|v| as_structure(v, 1).cloned())
                .transpose()?,
            command_ref: optional_uint(s, 2)?,
        })
    }

    fn encode(&self) -> Result<TlvValue, TlvError> {
        let mut s = TlvStructure::new();
        ctx(&mut s, 0, self.path.encode()?)?;
        if let Some(f) = &self.fields {
            ctx(&mut s, 1, TlvValue::Structure(f.clone()))?;
        }
        if let Some(r) = self.command_ref {
            ctx(&mut s, 2, uint_value(r))?;
        }
        Ok(TlvValue::Structure(s))
    }
}

/// Returns `true` when `path` addresses a Matter cluster command that requires a timed
/// interaction (`TimedRequest` followed by a timed `InvokeRequest`), such as Door Lock
/// (`0x0101`) or Administrator Commissioning (`0x003C`) commands.
pub fn requires_timed_interaction(path: &CommandPath) -> bool {
    path.cluster == ClusterId::new(0x0101) || path.cluster == ClusterId::new(0x003C)
}

/// A [`CommandData`] proven to be safe for an untimed [`InvokeRequest`].
///
/// Construct via [`crate::clusters::UntimedCommand::to_untimed_command_data`] (enforced at
/// compile time) or [`TryFrom<CommandData>`] (enforced at runtime).
#[derive(Debug, Clone, PartialEq)]
pub struct UntimedCommandData(CommandData);

impl UntimedCommandData {
    pub(crate) fn new_unchecked(data: CommandData) -> Self {
        UntimedCommandData(data)
    }

    /// The underlying command data.
    pub fn as_command_data(&self) -> &CommandData {
        &self.0
    }

    /// Consumes the wrapper and returns the underlying [`CommandData`].
    pub fn into_inner(self) -> CommandData {
        self.0
    }
}

impl TryFrom<CommandData> for UntimedCommandData {
    type Error = ImError;

    fn try_from(data: CommandData) -> Result<Self, Self::Error> {
        if requires_timed_interaction(&data.path) {
            return Err(ImError::TimedInteractionRequired(data.path));
        }
        Ok(UntimedCommandData(data))
    }
}

/// A [`CommandData`] prepared for submission inside a [`TimedWindow`].
#[derive(Debug, Clone, PartialEq)]
pub struct TimedCommandData(CommandData);

impl TimedCommandData {
    pub(crate) fn new_unchecked(data: CommandData) -> Self {
        TimedCommandData(data)
    }

    /// The underlying command data.
    pub fn as_command_data(&self) -> &CommandData {
        &self.0
    }

    /// Consumes the wrapper and returns the underlying [`CommandData`].
    pub fn into_inner(self) -> CommandData {
        self.0
    }
}

impl From<CommandData> for TimedCommandData {
    fn from(data: CommandData) -> Self {
        TimedCommandData(data)
    }
}

/// `InvokeRequestMessage`. Build one with [`InvokeRequest::untimed`] / [`InvokeRequest::new`]
/// (untimed; rejects timed-only commands) or [`TimedWindow::invoke`] /
/// [`TimedWindow::invoke_timed`] (timed, as locks and commissioning windows require).
#[derive(Debug, Clone, PartialEq)]
pub struct InvokeRequest {
    suppress_response: bool,
    timed_request: bool,
    invoke_requests: Vec<CommandData>,
}

impl InvokeRequest {
    /// An untimed invoke built from compile-time verified [`UntimedCommandData`] values.
    ///
    /// Commands whose `ClusterCommand::TIMED == true` (such as `DoorLock::LockDoor` or
    /// `DoorLock::UnlockDoor`) do not implement [`crate::clusters::UntimedCommand`] and
    /// cannot be passed here.
    pub fn untimed(commands: Vec<UntimedCommandData>) -> Self {
        InvokeRequest {
            suppress_response: false,
            timed_request: false,
            invoke_requests: commands
                .into_iter()
                .map(UntimedCommandData::into_inner)
                .collect(),
        }
    }

    /// An untimed invoke. Fails closed with [`ImError::TimedInteractionRequired`] if any
    /// command requires a timed interaction.
    pub fn new(commands: Vec<CommandData>) -> Result<Self, ImError> {
        for command in &commands {
            if requires_timed_interaction(&command.path) {
                return Err(ImError::TimedInteractionRequired(command.path));
            }
        }
        Ok(InvokeRequest {
            suppress_response: false,
            timed_request: false,
            invoke_requests: commands,
        })
    }

    /// Asks the node not to answer.
    pub fn suppressing_response(mut self) -> Self {
        self.suppress_response = true;
        self
    }

    /// Whether this invoke is part of a timed interaction.
    pub fn is_timed(&self) -> bool {
        self.timed_request
    }

    /// Whether the node should not answer.
    pub fn suppress_response(&self) -> bool {
        self.suppress_response
    }

    /// The commands.
    pub fn commands(&self) -> &[CommandData] {
        &self.invoke_requests
    }

    /// Parses the payload (as a node would).
    pub fn decode(payload: &[u8]) -> Result<Self, ImError> {
        let s = structure_of(payload)?;
        Ok(InvokeRequest {
            suppress_response: required_bool(&s, 0)?,
            timed_request: required_bool(&s, 1)?,
            invoke_requests: required_array(&s, 2, CommandData::decode)?,
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            ctx(&mut s, 0, TlvValue::Bool(self.suppress_response))?;
            ctx(&mut s, 1, TlvValue::Bool(self.timed_request))?;
            encode_array(&mut s, 2, &self.invoke_requests, CommandData::encode)?;
            Ok(s)
        };
        build().map(message).unwrap_or_default()
    }
}

/// `CommandStatusIB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandStatus {
    /// The path.
    pub path: CommandPath,
    /// The status.
    pub status: StatusIb,
    /// `Ref`.
    pub command_ref: Option<u16>,
}

/// `InvokeResponseIB`: exactly one of a response command or a status.
#[derive(Debug, Clone, PartialEq)]
pub enum InvokeResponseItem {
    /// A response command with fields.
    Command(CommandData),
    /// A status for the command.
    Status(CommandStatus),
}

impl InvokeResponseItem {
    fn decode(v: &TlvValue, tag: u8) -> Result<Self, ImError> {
        let s = as_structure(v, tag)?;
        match (s.context(0), s.context(1)) {
            (Some(c), None) => Ok(InvokeResponseItem::Command(CommandData::decode(c, 0)?)),
            (None, Some(st)) => {
                let st = as_structure(st, 1)?;
                Ok(InvokeResponseItem::Status(CommandStatus {
                    path: CommandPath::decode(required(st, 0)?, 0)?,
                    status: StatusIb::decode(required(st, 1)?, 1)?,
                    command_ref: optional_uint(st, 2)?,
                }))
            }
            _ => Err(ImError::AmbiguousEntry(tag)),
        }
    }

    fn encode(&self) -> Result<TlvValue, TlvError> {
        let mut s = TlvStructure::new();
        match self {
            InvokeResponseItem::Command(c) => ctx(&mut s, 0, c.encode()?)?,
            InvokeResponseItem::Status(st) => {
                let mut inner = TlvStructure::new();
                ctx(&mut inner, 0, st.path.encode()?)?;
                ctx(&mut inner, 1, st.status.encode()?)?;
                if let Some(r) = st.command_ref {
                    ctx(&mut inner, 2, uint_value(r))?;
                }
                ctx(&mut s, 1, TlvValue::Structure(inner))?;
            }
        }
        Ok(TlvValue::Structure(s))
    }
}

/// `InvokeResponseMessage`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct InvokeResponse {
    /// Suppress response.
    pub suppress_response: bool,
    /// One item per command.
    pub invoke_responses: Vec<InvokeResponseItem>,
    /// More chunks follow.
    pub more_chunked_messages: bool,
}

impl InvokeResponse {
    /// Parses the payload.
    pub fn decode(payload: &[u8]) -> Result<Self, ImError> {
        let s = structure_of(payload)?;
        Ok(InvokeResponse {
            suppress_response: required_bool(&s, 0)?,
            invoke_responses: required_array(&s, 1, InvokeResponseItem::decode)?,
            more_chunked_messages: optional_bool(&s, 2)?.unwrap_or(false),
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        let build = || -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            ctx(&mut s, 0, TlvValue::Bool(self.suppress_response))?;
            encode_array(
                &mut s,
                1,
                &self.invoke_responses,
                InvokeResponseItem::encode,
            )?;
            if self.more_chunked_messages {
                ctx(&mut s, 2, TlvValue::Bool(true))?;
            }
            Ok(s)
        };
        build().map(message).unwrap_or_default()
    }
}

/// `TimedRequestMessage`: the window, in milliseconds, within which the timed action must
/// arrive. Zero is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimedRequest {
    /// The timeout.
    pub timeout_ms: NonZeroU16,
}

impl TimedRequest {
    /// Parses the payload.
    pub fn decode(payload: &[u8]) -> Result<Self, ImError> {
        let s = structure_of(payload)?;
        let raw: u16 = required_uint(&s, 0)?;
        Ok(TimedRequest {
            timeout_ms: NonZeroU16::new(raw).ok_or(FieldError::Invalid(0))?,
        })
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut s = TlvStructure::new();
        if ctx(&mut s, 0, uint_value(self.timeout_ms.get())).is_err() {
            return message(TlvStructure::new());
        }
        message(s)
    }

    /// Starts a timed interaction at `now`: returns the pending state and the request.
    pub fn start(timeout_ms: NonZeroU16, now: Instant) -> (PendingTimed, TimedRequest) {
        (
            PendingTimed {
                deadline: now.saturating_add_millis(u64::from(timeout_ms.get())),
            },
            TimedRequest { timeout_ms },
        )
    }
}

/// A `TimedRequest` sent, waiting for the node's status response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingTimed {
    deadline: Instant,
}

impl PendingTimed {
    /// Parses the node's `StatusResponse`. Success before the deadline opens the window.
    pub fn on_status_response(self, payload: &[u8], now: Instant) -> Result<TimedWindow, ImError> {
        let response = StatusResponse::decode(payload)?;
        if !response.status.is_success() {
            return Err(ImError::TimedRequestRefused(response.status.get()));
        }
        if now >= self.deadline {
            return Err(ImError::TimedWindowExpired);
        }
        Ok(TimedWindow {
            deadline: self.deadline,
        })
    }
}

/// An open timed window: the only way to build a timed invoke or write. Consumed by use.
#[derive(Debug, PartialEq, Eq)]
pub struct TimedWindow {
    deadline: Instant,
}

impl TimedWindow {
    /// When the window closes, on the caller's clock.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    fn check(&self, now: Instant) -> Result<(), ImError> {
        if now >= self.deadline {
            Err(ImError::TimedWindowExpired)
        } else {
            Ok(())
        }
    }

    /// The timed invoke, if the window is still open at `now`.
    pub fn invoke(
        self,
        commands: Vec<CommandData>,
        now: Instant,
    ) -> Result<InvokeRequest, ImError> {
        self.check(now)?;
        Ok(InvokeRequest {
            suppress_response: false,
            timed_request: true,
            invoke_requests: commands,
        })
    }

    /// A timed invoke built from [`TimedCommandData`] values, if the window is still open at
    /// `now`.
    pub fn invoke_timed(
        self,
        commands: Vec<TimedCommandData>,
        now: Instant,
    ) -> Result<InvokeRequest, ImError> {
        self.invoke(
            commands
                .into_iter()
                .map(TimedCommandData::into_inner)
                .collect(),
            now,
        )
    }

    /// The timed write, if the window is still open at `now`.
    pub fn write(self, writes: Vec<AttributeData>, now: Instant) -> Result<WriteRequest, ImError> {
        self.check(now)?;
        WriteRequest::build(writes, true)
    }
}

/// Caps on one chunked report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkLimits {
    /// Most chunks one report may span.
    pub max_chunks: u32,
    /// Most attribute items (values, statuses, list items and event reports) in total.
    pub max_items: usize,
}

impl Default for ChunkLimits {
    fn default() -> Self {
        ChunkLimits {
            max_chunks: 64,
            max_items: 4096,
        }
    }
}

/// A complete report, chunks joined and list items folded into their lists.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AssembledReport {
    /// The subscription, for subscription reports.
    pub subscription_id: Option<SubscriptionId>,
    /// Attribute values and statuses, in arrival order.
    pub attribute_reports: Vec<AttributeReport>,
    /// Raw event reports.
    pub event_reports: Vec<TlvValue>,
    /// Chunks the report spanned.
    pub chunks: u32,
}

/// The next state of a [`ReportAssembler`].
#[derive(Debug)]
pub enum Assembly {
    /// More chunks follow; acknowledge this one and keep the assembler.
    More(ReportAssembler),
    /// The report is complete.
    Complete(AssembledReport),
}

/// Joins a chunked `ReportData` sequence under [`ChunkLimits`]. Consumed on error, so a
/// refused report leaves nothing half-applied.
#[derive(Debug)]
pub struct ReportAssembler {
    limits: ChunkLimits,
    items: usize,
    report: AssembledReport,
}

impl ReportAssembler {
    /// An empty assembler.
    pub fn new(limits: ChunkLimits) -> Self {
        ReportAssembler {
            limits,
            items: 0,
            report: AssembledReport::default(),
        }
    }

    fn count(&mut self, n: usize) -> Result<(), ImError> {
        self.items = self.items.saturating_add(n);
        if self.items > self.limits.max_items {
            return Err(ImError::TooManyAttributes(self.limits.max_items));
        }
        Ok(())
    }

    /// Adds one chunk.
    pub fn push(mut self, chunk: ReportData) -> Result<Assembly, ImError> {
        let chunks = self.report.chunks.saturating_add(1);
        if chunks > self.limits.max_chunks {
            return Err(ImError::TooManyChunks(self.limits.max_chunks));
        }
        if self.report.chunks == 0 {
            self.report.subscription_id = chunk.subscription_id;
        } else if self.report.subscription_id != chunk.subscription_id {
            return Err(ImError::SubscriptionMismatch);
        }
        self.report.chunks = chunks;
        self.count(chunk.event_reports.len())?;
        self.report.event_reports.extend(chunk.event_reports);
        for entry in chunk.attribute_reports {
            self.count(1)?;
            self.fold(entry)?;
        }
        if chunk.more_chunked_messages {
            Ok(Assembly::More(self))
        } else {
            Ok(Assembly::Complete(self.report))
        }
    }

    fn fold(&mut self, entry: AttributeReport) -> Result<(), ImError> {
        let AttributeReport::Data(data) = &entry else {
            self.report.attribute_reports.push(entry);
            return Ok(());
        };
        if data.path.list_index != Some(ListIndex::Append) {
            if data.path.concrete().is_none() {
                return Err(ImError::WildcardPath);
            }
            self.report.attribute_reports.push(entry);
            return Ok(());
        }
        let target = data.path.concrete().ok_or(ImError::WildcardPath)?;
        let list = self
            .report
            .attribute_reports
            .iter_mut()
            .rev()
            .find_map(|r| match r {
                AttributeReport::Data(d)
                    if d.path.list_index.is_none() && d.path.concrete() == Some(target) =>
                {
                    match &mut d.data {
                        TlvValue::Array(items) => Some(items),
                        _ => None,
                    }
                }
                _ => None,
            })
            .ok_or(ImError::OrphanListItem)?;
        list.push(data.data.clone());
        Ok(())
    }
}

/// What [`AttributeCache::apply`] did with one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// Stored.
    Applied,
    /// Refused: the cache holds a newer data version for this cluster instance.
    Stale {
        /// The version held.
        current: DataVersion,
        /// The version offered.
        offered: DataVersion,
    },
}

#[derive(Debug, Clone, PartialEq, Default)]
struct ClusterState {
    version: Option<DataVersion>,
    attributes: BTreeMap<AttributeId, TlvValue>,
}

/// Last known attribute values per cluster instance, guarded by data version.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AttributeCache {
    clusters: BTreeMap<ClusterPath, ClusterState>,
}

impl AttributeCache {
    /// An empty cache.
    pub fn new() -> Self {
        AttributeCache::default()
    }

    /// Stores one value unless its data version is older than the cluster instance's.
    pub fn apply(&mut self, data: &AttributeData) -> Result<ApplyOutcome, ImError> {
        if data.path.list_index.is_some() {
            return Err(ImError::OrphanListItem);
        }
        let path = data.path.concrete().ok_or(ImError::WildcardPath)?;
        let offered = data.data_version.ok_or(ImError::MissingDataVersion)?;
        let state = self
            .clusters
            .entry(ClusterPath {
                endpoint: path.endpoint,
                cluster: path.cluster,
            })
            .or_default();
        if let Some(current) = state.version {
            if offered.is_older_than(current) {
                return Ok(ApplyOutcome::Stale { current, offered });
            }
        }
        state.version = Some(offered);
        state.attributes.insert(path.attribute, data.data.clone());
        Ok(ApplyOutcome::Applied)
    }

    /// Applies every value of an assembled report, returning each outcome by path. Status
    /// entries are skipped; malformed values are reported as errors and change nothing.
    pub fn apply_report(
        &mut self,
        report: &AssembledReport,
    ) -> Vec<(AttributePath, Result<ApplyOutcome, ImError>)> {
        report
            .attribute_reports
            .iter()
            .filter_map(|r| match r {
                AttributeReport::Data(d) => Some((d.path, self.apply(d))),
                AttributeReport::Status(_) => None,
            })
            .collect()
    }

    /// The cached value at `path`.
    pub fn get(&self, path: ConcreteAttributePath) -> Option<&TlvValue> {
        self.clusters
            .get(&ClusterPath {
                endpoint: path.endpoint,
                cluster: path.cluster,
            })
            .and_then(|c| c.attributes.get(&path.attribute))
    }

    /// The data version held for a cluster instance.
    pub fn data_version(&self, path: ClusterPath) -> Option<DataVersion> {
        self.clusters.get(&path).and_then(|c| c.version)
    }

    /// Filters for every cluster instance held, for a cheap resubscribe.
    pub fn data_version_filters(&self) -> Vec<DataVersionFilter> {
        self.clusters
            .iter()
            .filter_map(|(path, state)| {
                state.version.map(|data_version| DataVersionFilter {
                    path: *path,
                    data_version,
                })
            })
            .collect()
    }
}
