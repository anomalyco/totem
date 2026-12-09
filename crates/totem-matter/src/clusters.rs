//! Typed ids and payload codecs for the clusters a controller needs to commission a node and
//! drive everyday lights and plugs (Matter Application Cluster Specification):
//!
//! | Cluster | Id | Used for |
//! | --- | --- | --- |
//! | [`descriptor`] | `0x001D` | device types, server clusters, parts list |
//! | [`basic_information`] | `0x0028` | vendor, product, names, versions |
//! | [`general_commissioning`] | `0x0030` | fail-safe, regulatory config, completion |
//! | [`operational_credentials`] | `0x003E` | attestation, CSR, root, NOC, fabric removal |
//! | [`administrator_commissioning`] | `0x003C` | opening a window for another ecosystem |
//! | [`identify`] | `0x0003` | blinking, flashing or beeping to locate a physical device |
//! | [`on_off`] | `0x0006` | switches and plugs |
//! | [`level_control`] | `0x0008` | brightness |
//! | [`color_control`] | `0x0300` | hue and saturation, CIE xy, colour temperature |
//!
//! The everyday and safety-critical home clusters (door locks, window coverings, thermostats,
//! sensors, power sources and bridged devices) live in [`home`] and are re-exported here.
//!
//! Commands implement [`ClusterCommand`]: a typed payload, its cluster and command ids,
//! whether it must travel in a timed interaction, and the TLV fields both ways. Attribute
//! values implement [`ClusterAttribute`]: decoding an attribute id the codec does not model
//! returns `Ok(None)` (newer devices carry more attributes), while a modelled attribute with
//! a value of the wrong type or out of its range is an error. Ranged values (levels, hue,
//! mireds, fabric indexes, labels) are newtypes whose constructors are the only check.

use core::num::NonZeroU8;

use crate::im::field::{array, optional_str, required, required_bytes, required_uint};
use crate::im::{
    AttributeId, ClusterId, CommandData, CommandId, CommandPath, EndpointId, FieldError,
    TimedCommandData, UntimedCommandData,
};
use crate::tlv::{TlvError, TlvStructure, TlvTag, TlvValue};

/// Why a cluster payload was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClusterError {
    /// A command field is missing, has the wrong type or is out of range.
    #[error(transparent)]
    Field(#[from] FieldError),
    /// A structure could not be built.
    #[error(transparent)]
    Tlv(#[from] TlvError),
    /// A command data block for another cluster or command.
    #[error("command {got_cluster:#06x}/{got_command:#04x} is not the one expected")]
    WrongCommand {
        /// The cluster in the path.
        got_cluster: u32,
        /// The command in the path.
        got_command: u32,
    },
    /// An attribute value has the wrong type or is out of range.
    #[error("attribute {0:#06x} has the wrong type or is out of range")]
    InvalidAttribute(u32),
}

/// A typed cluster command (request or response).
pub trait ClusterCommand: Sized {
    /// The cluster.
    const CLUSTER: ClusterId;
    /// The command.
    const COMMAND: CommandId;
    /// True when the command must be sent inside a timed interaction.
    const TIMED: bool = false;

    /// The command fields.
    fn to_fields(&self) -> Result<TlvStructure, TlvError>;

    /// Parses the command fields.
    fn from_fields(fields: &TlvStructure) -> Result<Self, ClusterError>;

    /// The `CommandDataIB` for `endpoint`.
    fn to_command_data(&self, endpoint: EndpointId) -> Result<CommandData, ClusterError> {
        Ok(CommandData {
            path: CommandPath {
                endpoint,
                cluster: Self::CLUSTER,
                command: Self::COMMAND,
            },
            fields: Some(self.to_fields()?),
            command_ref: None,
        })
    }

    /// Parses a `CommandDataIB`, checking the path names this command.
    fn from_command_data(data: &CommandData) -> Result<Self, ClusterError> {
        if data.path.cluster != Self::CLUSTER || data.path.command != Self::COMMAND {
            return Err(ClusterError::WrongCommand {
                got_cluster: data.path.cluster.get(),
                got_command: data.path.command.get(),
            });
        }
        match &data.fields {
            Some(fields) => Self::from_fields(fields),
            None => Self::from_fields(&TlvStructure::new()),
        }
    }
}

/// Marker trait for commands that may travel in an untimed [`crate::im::InvokeRequest`].
///
/// Commands with `TIMED == true` (such as [`door_lock::LockDoor`] and
/// [`door_lock::UnlockDoor`]) do not implement `UntimedCommand`, so attempting to build an
/// untimed invoke with them is a compile-time error:
///
/// ```compile_fail
/// use totem_matter::clusters::door_lock::LockDoor;
/// use totem_matter::clusters::UntimedCommand;
/// use totem_matter::im::{EndpointId, InvokeRequest};
///
/// let cmd = LockDoor::default().to_untimed_command_data(EndpointId::new(1)).unwrap();
/// let _req = InvokeRequest::untimed(vec![cmd]);
/// ```
///
/// ```compile_fail
/// use totem_matter::clusters::door_lock::UnlockDoor;
/// use totem_matter::clusters::UntimedCommand;
/// use totem_matter::im::{EndpointId, InvokeRequest};
///
/// let cmd = UnlockDoor::default().to_untimed_command_data(EndpointId::new(1)).unwrap();
/// let _req = InvokeRequest::untimed(vec![cmd]);
/// ```
pub trait UntimedCommand: ClusterCommand {
    /// Encodes `self` into an [`UntimedCommandData`] proven at compile time to have
    /// `Self::TIMED == false`.
    fn to_untimed_command_data(
        &self,
        endpoint: EndpointId,
    ) -> Result<UntimedCommandData, ClusterError> {
        const { assert!(!Self::TIMED, "UntimedCommand must have TIMED == false") };
        Ok(UntimedCommandData::new_unchecked(
            self.to_command_data(endpoint)?,
        ))
    }
}

/// Marker trait for commands that must travel inside a timed interaction (`TimedRequest`
/// followed by a timed [`crate::im::InvokeRequest`]).
pub trait TimedCommand: ClusterCommand {
    /// Encodes `self` into a [`TimedCommandData`] for submission through
    /// [`crate::im::TimedWindow::invoke_timed`].
    fn to_timed_command_data(&self, endpoint: EndpointId) -> Result<TimedCommandData, ClusterError> {
        const { assert!(Self::TIMED, "TimedCommand must have TIMED == true") };
        Ok(TimedCommandData::new_unchecked(
            self.to_command_data(endpoint)?,
        ))
    }
}

/// A typed attribute value of one cluster.
pub trait ClusterAttribute: Sized {
    /// The cluster.
    const CLUSTER: ClusterId;

    /// The attribute id of this value.
    fn id(&self) -> AttributeId;

    /// The TLV value, as reported or written.
    fn to_tlv(&self) -> TlvValue;

    /// Decodes the value of attribute `id`; `Ok(None)` for attributes this codec does not
    /// model.
    fn decode(id: AttributeId, value: &TlvValue) -> Result<Option<Self>, ClusterError>;
}

/// Global attributes every cluster carries.
pub mod global {
    use crate::im::AttributeId;

    /// `GeneratedCommandList`.
    pub const GENERATED_COMMAND_LIST: AttributeId = AttributeId::new(0xFFF8);
    /// `AcceptedCommandList`.
    pub const ACCEPTED_COMMAND_LIST: AttributeId = AttributeId::new(0xFFF9);
    /// `AttributeList`.
    pub const ATTRIBUTE_LIST: AttributeId = AttributeId::new(0xFFFB);
    /// `FeatureMap`.
    pub const FEATURE_MAP: AttributeId = AttributeId::new(0xFFFC);
    /// `ClusterRevision`.
    pub const CLUSTER_REVISION: AttributeId = AttributeId::new(0xFFFD);
}

macro_rules! bounded_uint {
    ($(#[$doc:meta])* $name:ident, $raw:ty, $min:expr, $max:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name($raw);

        impl $name {
            /// The smallest valid value.
            pub const MIN: $raw = $min;
            /// The largest valid value.
            pub const MAX: $raw = $max;

            /// Parses a raw value, refusing anything outside `MIN..=MAX`.
            pub const fn new(raw: $raw) -> Option<Self> {
                match raw {
                    Self::MIN..=Self::MAX => Some($name(raw)),
                    _ => None,
                }
            }

            /// The raw value.
            pub const fn get(self) -> $raw {
                self.0
            }
        }
    };
}

/// UTF-8 text of at most `MAX` bytes (labels, names, debug text).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct BoundedText<const MAX: usize>(String);

impl<const MAX: usize> BoundedText<MAX> {
    /// Wraps `text` if it is at most `MAX` bytes.
    pub fn new(text: impl Into<String>) -> Option<Self> {
        let text = text.into();
        (text.len() <= MAX).then_some(BoundedText(text))
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A fabric index: `1..=254`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FabricIndex(NonZeroU8);

impl FabricIndex {
    /// Parses a raw fabric index.
    pub const fn new(raw: u8) -> Option<Self> {
        if raw == 0xFF {
            return None;
        }
        match NonZeroU8::new(raw) {
            Some(v) => Some(FabricIndex(v)),
            None => None,
        }
    }

    /// The raw index.
    pub const fn get(self) -> u8 {
        self.0.get()
    }
}

// ---- small shared helpers ----

fn put(s: &mut TlvStructure, tag: u8, value: TlvValue) -> Result<(), TlvError> {
    s.push(TlvTag::Context(tag), value)
}

fn uv(v: impl Into<u64>) -> TlvValue {
    TlvValue::UInt(v.into())
}

fn nullable(v: Option<impl Into<u64>>) -> TlvValue {
    v.map_or(TlvValue::Null, |v| TlvValue::UInt(v.into()))
}

fn text<const MAX: usize>(t: &BoundedText<MAX>) -> TlvValue {
    TlvValue::Utf8(t.0.clone())
}

fn ranged<R: TryFrom<u64>, T>(
    s: &TlvStructure,
    tag: u8,
    parse: impl Fn(R) -> Option<T>,
) -> Result<T, ClusterError> {
    parse(required_uint(s, tag)?).ok_or(ClusterError::Field(FieldError::Invalid(tag)))
}

fn nullable_field<T: TryFrom<u64>>(s: &TlvStructure, tag: u8) -> Result<Option<T>, ClusterError> {
    match required(s, tag)? {
        TlvValue::Null => Ok(None),
        v => v
            .as_u64()
            .and_then(|n| T::try_from(n).ok())
            .map(Some)
            .ok_or(ClusterError::Field(FieldError::Invalid(tag))),
    }
}

fn fixed_bytes<const N: usize>(s: &TlvStructure, tag: u8) -> Result<[u8; N], ClusterError> {
    <[u8; N]>::try_from(required_bytes(s, tag)?)
        .map_err(|_| ClusterError::Field(FieldError::Invalid(tag)))
}

fn bounded_bytes(s: &TlvStructure, tag: u8, max: usize) -> Result<Vec<u8>, ClusterError> {
    let bytes = required_bytes(s, tag)?;
    if bytes.len() > max {
        return Err(FieldError::Invalid(tag).into());
    }
    Ok(bytes.to_vec())
}

fn field_text<const MAX: usize>(
    s: &TlvStructure,
    tag: u8,
) -> Result<Option<BoundedText<MAX>>, ClusterError> {
    optional_str(s, tag)?
        .map(|t| BoundedText::new(t).ok_or(ClusterError::Field(FieldError::Invalid(tag))))
        .transpose()
}

fn bad(id: AttributeId) -> ClusterError {
    ClusterError::InvalidAttribute(id.get())
}

fn attr_uint<T: TryFrom<u64>>(v: &TlvValue, id: AttributeId) -> Result<T, ClusterError> {
    v.as_u64().and_then(|n| T::try_from(n).ok()).ok_or(bad(id))
}

fn attr_ranged<R: TryFrom<u64>, T>(
    v: &TlvValue,
    id: AttributeId,
    parse: impl Fn(R) -> Option<T>,
) -> Result<T, ClusterError> {
    parse(attr_uint(v, id)?).ok_or(bad(id))
}

fn attr_nullable<R: TryFrom<u64>, T>(
    v: &TlvValue,
    id: AttributeId,
    parse: impl Fn(R) -> Option<T>,
) -> Result<Option<T>, ClusterError> {
    match v {
        TlvValue::Null => Ok(None),
        v => attr_ranged(v, id, parse).map(Some),
    }
}

fn attr_bool(v: &TlvValue, id: AttributeId) -> Result<bool, ClusterError> {
    v.as_bool().ok_or(bad(id))
}

fn attr_text<const MAX: usize>(
    v: &TlvValue,
    id: AttributeId,
) -> Result<BoundedText<MAX>, ClusterError> {
    v.as_str().and_then(BoundedText::new).ok_or(bad(id))
}

fn attr_array(v: &TlvValue, id: AttributeId) -> Result<&[TlvValue], ClusterError> {
    array(v, 0).map_err(|_| bad(id))
}

fn empty_fields() -> Result<TlvStructure, TlvError> {
    Ok(TlvStructure::new())
}

macro_rules! no_field_command {
    ($(#[$doc:meta])* $name:ident, $cluster:expr, $command:expr, false) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        pub struct $name;

        impl crate::clusters::ClusterCommand for $name {
            const CLUSTER: crate::im::ClusterId = $cluster;
            const COMMAND: crate::im::CommandId = crate::im::CommandId::new($command);
            const TIMED: bool = false;

            fn to_fields(&self) -> Result<crate::tlv::TlvStructure, crate::tlv::TlvError> {
                super::empty_fields()
            }

            fn from_fields(
                _: &crate::tlv::TlvStructure,
            ) -> Result<Self, crate::clusters::ClusterError> {
                Ok($name)
            }
        }

        impl crate::clusters::UntimedCommand for $name {}
    };
    ($(#[$doc:meta])* $name:ident, $cluster:expr, $command:expr, true) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        pub struct $name;

        impl crate::clusters::ClusterCommand for $name {
            const CLUSTER: crate::im::ClusterId = $cluster;
            const COMMAND: crate::im::CommandId = crate::im::CommandId::new($command);
            const TIMED: bool = true;

            fn to_fields(&self) -> Result<crate::tlv::TlvStructure, crate::tlv::TlvError> {
                super::empty_fields()
            }

            fn from_fields(
                _: &crate::tlv::TlvStructure,
            ) -> Result<Self, crate::clusters::ClusterError> {
                Ok($name)
            }
        }

        impl crate::clusters::TimedCommand for $name {}
    };
}

/// Descriptor (`0x001D`).
pub mod descriptor {
    use super::{attr_array, attr_ranged, attr_uint, bad, ClusterAttribute, ClusterError};
    use crate::im::{AttributeId, ClusterId, EndpointId};
    use crate::tlv::{TlvStructure, TlvTag, TlvValue};

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x001D);

    /// `DeviceTypeList`.
    pub const DEVICE_TYPE_LIST: AttributeId = AttributeId::new(0x0000);
    /// `ServerList`.
    pub const SERVER_LIST: AttributeId = AttributeId::new(0x0001);
    /// `ClientList`.
    pub const CLIENT_LIST: AttributeId = AttributeId::new(0x0002);
    /// `PartsList`.
    pub const PARTS_LIST: AttributeId = AttributeId::new(0x0003);

    /// `DeviceTypeStruct`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct DeviceType {
        /// The device type id (for example `0x0100` On/Off Light).
        pub device_type: u32,
        /// The device type revision, at least 1.
        pub revision: u16,
    }

    /// A Descriptor attribute value.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DescriptorAttribute {
        /// Device types on the endpoint.
        DeviceTypeList(Vec<DeviceType>),
        /// Server clusters on the endpoint.
        ServerList(Vec<ClusterId>),
        /// Client clusters on the endpoint.
        ClientList(Vec<ClusterId>),
        /// Child endpoints.
        PartsList(Vec<EndpointId>),
    }

    fn ids<T>(
        v: &TlvValue,
        id: AttributeId,
        wrap: fn(u64) -> Option<T>,
    ) -> Result<Vec<T>, ClusterError> {
        attr_array(v, id)?
            .iter()
            .map(|item| attr_ranged(item, id, wrap))
            .collect()
    }

    impl ClusterAttribute for DescriptorAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            match self {
                DescriptorAttribute::DeviceTypeList(_) => DEVICE_TYPE_LIST,
                DescriptorAttribute::ServerList(_) => SERVER_LIST,
                DescriptorAttribute::ClientList(_) => CLIENT_LIST,
                DescriptorAttribute::PartsList(_) => PARTS_LIST,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            let uints = |v: Vec<u64>| TlvValue::Array(v.into_iter().map(TlvValue::UInt).collect());
            match self {
                DescriptorAttribute::DeviceTypeList(list) => TlvValue::Array(
                    list.iter()
                        .map(|d| {
                            let s = TlvStructure::new()
                                .with(TlvTag::Context(0), TlvValue::UInt(u64::from(d.device_type)))
                                .and_then(|s| {
                                    s.with(
                                        TlvTag::Context(1),
                                        TlvValue::UInt(u64::from(d.revision)),
                                    )
                                });
                            TlvValue::Structure(s.unwrap_or_default())
                        })
                        .collect(),
                ),
                DescriptorAttribute::ServerList(l) | DescriptorAttribute::ClientList(l) => {
                    uints(l.iter().map(|c| u64::from(c.get())).collect())
                }
                DescriptorAttribute::PartsList(l) => {
                    uints(l.iter().map(|e| u64::from(e.get())).collect())
                }
            }
        }

        fn decode(id: AttributeId, value: &TlvValue) -> Result<Option<Self>, ClusterError> {
            let cluster = |raw: u64| u32::try_from(raw).ok().map(ClusterId::new);
            let endpoint = |raw: u64| u16::try_from(raw).ok().map(EndpointId::new);
            Ok(Some(match id {
                DEVICE_TYPE_LIST => DescriptorAttribute::DeviceTypeList(
                    attr_array(value, id)?
                        .iter()
                        .map(|item| {
                            let s = item.as_structure().ok_or(bad(id))?;
                            let device_type = attr_uint(s.context(0).ok_or(bad(id))?, id)?;
                            let revision: u16 = attr_uint(s.context(1).ok_or(bad(id))?, id)?;
                            if revision == 0 {
                                return Err(bad(id));
                            }
                            Ok(DeviceType {
                                device_type,
                                revision,
                            })
                        })
                        .collect::<Result<_, _>>()?,
                ),
                SERVER_LIST => DescriptorAttribute::ServerList(ids(value, id, cluster)?),
                CLIENT_LIST => DescriptorAttribute::ClientList(ids(value, id, cluster)?),
                PARTS_LIST => DescriptorAttribute::PartsList(ids(value, id, endpoint)?),
                _ => return Ok(None),
            }))
        }
    }
}

/// Basic Information (`0x0028`).
pub mod basic_information {
    use super::{attr_bool, attr_text, attr_uint, BoundedText, ClusterAttribute, ClusterError};
    use crate::ids::{ProductId, VendorId};
    use crate::im::{AttributeId, ClusterId};
    use crate::tlv::TlvValue;

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0028);

    /// `DataModelRevision`.
    pub const DATA_MODEL_REVISION: AttributeId = AttributeId::new(0x0000);
    /// `VendorName`.
    pub const VENDOR_NAME: AttributeId = AttributeId::new(0x0001);
    /// `VendorID`.
    pub const VENDOR_ID: AttributeId = AttributeId::new(0x0002);
    /// `ProductName`.
    pub const PRODUCT_NAME: AttributeId = AttributeId::new(0x0003);
    /// `ProductID`.
    pub const PRODUCT_ID: AttributeId = AttributeId::new(0x0004);
    /// `NodeLabel` (writable).
    pub const NODE_LABEL: AttributeId = AttributeId::new(0x0005);
    /// `Location`.
    pub const LOCATION: AttributeId = AttributeId::new(0x0006);
    /// `HardwareVersion`.
    pub const HARDWARE_VERSION: AttributeId = AttributeId::new(0x0007);
    /// `HardwareVersionString`.
    pub const HARDWARE_VERSION_STRING: AttributeId = AttributeId::new(0x0008);
    /// `SoftwareVersion`.
    pub const SOFTWARE_VERSION: AttributeId = AttributeId::new(0x0009);
    /// `SoftwareVersionString`.
    pub const SOFTWARE_VERSION_STRING: AttributeId = AttributeId::new(0x000A);
    /// `SerialNumber`.
    pub const SERIAL_NUMBER: AttributeId = AttributeId::new(0x000F);
    /// `Reachable`.
    pub const REACHABLE: AttributeId = AttributeId::new(0x0011);
    /// `UniqueID`.
    pub const UNIQUE_ID: AttributeId = AttributeId::new(0x0012);

    /// A name or label of at most 32 bytes.
    pub type Label = BoundedText<32>;
    /// A version string of at most 64 bytes.
    pub type VersionString = BoundedText<64>;

    /// A Basic Information attribute value.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum BasicInformationAttribute {
        /// `DataModelRevision`.
        DataModelRevision(u16),
        /// `VendorName`.
        VendorName(Label),
        /// `VendorID`.
        VendorId(VendorId),
        /// `ProductName`.
        ProductName(Label),
        /// `ProductID`.
        ProductId(ProductId),
        /// `NodeLabel`.
        NodeLabel(Label),
        /// `Location`: an ISO 3166-1 alpha-2 code or `XX`.
        Location(BoundedText<2>),
        /// `HardwareVersion`.
        HardwareVersion(u16),
        /// `HardwareVersionString`.
        HardwareVersionString(VersionString),
        /// `SoftwareVersion`.
        SoftwareVersion(u32),
        /// `SoftwareVersionString`.
        SoftwareVersionString(VersionString),
        /// `SerialNumber`.
        SerialNumber(Label),
        /// `Reachable`.
        Reachable(bool),
        /// `UniqueID`.
        UniqueId(Label),
    }

    impl ClusterAttribute for BasicInformationAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::BasicInformationAttribute as A;
            match self {
                A::DataModelRevision(_) => DATA_MODEL_REVISION,
                A::VendorName(_) => VENDOR_NAME,
                A::VendorId(_) => VENDOR_ID,
                A::ProductName(_) => PRODUCT_NAME,
                A::ProductId(_) => PRODUCT_ID,
                A::NodeLabel(_) => NODE_LABEL,
                A::Location(_) => LOCATION,
                A::HardwareVersion(_) => HARDWARE_VERSION,
                A::HardwareVersionString(_) => HARDWARE_VERSION_STRING,
                A::SoftwareVersion(_) => SOFTWARE_VERSION,
                A::SoftwareVersionString(_) => SOFTWARE_VERSION_STRING,
                A::SerialNumber(_) => SERIAL_NUMBER,
                A::Reachable(_) => REACHABLE,
                A::UniqueId(_) => UNIQUE_ID,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::BasicInformationAttribute as A;
            match self {
                A::DataModelRevision(v) | A::HardwareVersion(v) => TlvValue::UInt(u64::from(*v)),
                A::VendorId(v) => TlvValue::UInt(u64::from(v.get())),
                A::ProductId(v) => TlvValue::UInt(u64::from(v.get())),
                A::SoftwareVersion(v) => TlvValue::UInt(u64::from(*v)),
                A::Reachable(v) => TlvValue::Bool(*v),
                A::VendorName(t)
                | A::ProductName(t)
                | A::NodeLabel(t)
                | A::SerialNumber(t)
                | A::UniqueId(t) => super::text(t),
                A::Location(t) => super::text(t),
                A::HardwareVersionString(t) | A::SoftwareVersionString(t) => super::text(t),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::BasicInformationAttribute as A;
            Ok(Some(match id {
                DATA_MODEL_REVISION => A::DataModelRevision(attr_uint(v, id)?),
                VENDOR_NAME => A::VendorName(attr_text(v, id)?),
                VENDOR_ID => A::VendorId(VendorId::new(attr_uint(v, id)?)),
                PRODUCT_NAME => A::ProductName(attr_text(v, id)?),
                PRODUCT_ID => A::ProductId(ProductId::new(attr_uint(v, id)?)),
                NODE_LABEL => A::NodeLabel(attr_text(v, id)?),
                LOCATION => A::Location(attr_text(v, id)?),
                HARDWARE_VERSION => A::HardwareVersion(attr_uint(v, id)?),
                HARDWARE_VERSION_STRING => A::HardwareVersionString(attr_text(v, id)?),
                SOFTWARE_VERSION => A::SoftwareVersion(attr_uint(v, id)?),
                SOFTWARE_VERSION_STRING => A::SoftwareVersionString(attr_text(v, id)?),
                SERIAL_NUMBER => A::SerialNumber(attr_text(v, id)?),
                REACHABLE => A::Reachable(attr_bool(v, id)?),
                UNIQUE_ID => A::UniqueId(attr_text(v, id)?),
                _ => return Ok(None),
            }))
        }
    }
}

/// General Commissioning (`0x0030`).
pub mod general_commissioning {
    use super::{
        attr_bool, attr_ranged, attr_uint, bad, field_text, put, ranged, uv, BoundedText,
        ClusterAttribute, ClusterCommand, ClusterError,
    };
    use crate::im::field::{optional_uint, required_uint};
    use crate::im::{AttributeId, ClusterId, CommandId, FieldError};
    use crate::tlv::{TlvError, TlvStructure, TlvTag, TlvValue};

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0030);

    /// `Breadcrumb`.
    pub const BREADCRUMB: AttributeId = AttributeId::new(0x0000);
    /// `BasicCommissioningInfo`.
    pub const BASIC_COMMISSIONING_INFO: AttributeId = AttributeId::new(0x0001);
    /// `RegulatoryConfig`.
    pub const REGULATORY_CONFIG: AttributeId = AttributeId::new(0x0002);
    /// `LocationCapability`.
    pub const LOCATION_CAPABILITY: AttributeId = AttributeId::new(0x0003);
    /// `SupportsConcurrentConnection`.
    pub const SUPPORTS_CONCURRENT_CONNECTION: AttributeId = AttributeId::new(0x0004);

    /// `RegulatoryLocationTypeEnum`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum RegulatoryLocation {
        /// Indoor only.
        Indoor,
        /// Outdoor only.
        Outdoor,
        /// Both.
        IndoorOutdoor,
    }

    impl RegulatoryLocation {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(RegulatoryLocation::Indoor),
                1 => Some(RegulatoryLocation::Outdoor),
                2 => Some(RegulatoryLocation::IndoorOutdoor),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                RegulatoryLocation::Indoor => 0,
                RegulatoryLocation::Outdoor => 1,
                RegulatoryLocation::IndoorOutdoor => 2,
            }
        }
    }

    /// `CommissioningErrorEnum`. Codes this crate does not know are kept, not refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum CommissioningError {
        /// Success.
        Ok,
        /// A value was outside its range.
        ValueOutsideRange,
        /// The fail-safe was armed by another session.
        InvalidAuthentication,
        /// No fail-safe is armed.
        NoFailSafe,
        /// Another administrator is commissioning.
        BusyWithOtherAdmin,
        /// A code from a newer specification.
        Other(u8),
    }

    impl CommissioningError {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Self {
            match raw {
                0 => CommissioningError::Ok,
                1 => CommissioningError::ValueOutsideRange,
                2 => CommissioningError::InvalidAuthentication,
                3 => CommissioningError::NoFailSafe,
                4 => CommissioningError::BusyWithOtherAdmin,
                other => CommissioningError::Other(other),
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                CommissioningError::Ok => 0,
                CommissioningError::ValueOutsideRange => 1,
                CommissioningError::InvalidAuthentication => 2,
                CommissioningError::NoFailSafe => 3,
                CommissioningError::BusyWithOtherAdmin => 4,
                CommissioningError::Other(v) => v,
            }
        }
    }

    /// A two-letter country code (ISO 3166-1 alpha-2, or `XX`), upper-case ASCII.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct CountryCode([u8; 2]);

    impl CountryCode {
        /// Parses two upper-case ASCII letters.
        pub fn new(text: &str) -> Option<Self> {
            let bytes: [u8; 2] = text.as_bytes().try_into().ok()?;
            bytes
                .iter()
                .all(u8::is_ascii_uppercase)
                .then_some(CountryCode(bytes))
        }

        /// The code.
        pub fn as_str(&self) -> &str {
            core::str::from_utf8(&self.0).unwrap_or("XX")
        }
    }

    /// `ArmFailSafe` (`0x00`). An expiry of 0 disarms the fail-safe.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ArmFailSafe {
        /// Seconds until the fail-safe expires.
        pub expiry_length_s: u16,
        /// Breadcrumb.
        pub breadcrumb: u64,
    }

    impl crate::clusters::UntimedCommand for ArmFailSafe {}

    impl ClusterCommand for ArmFailSafe {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x00);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.expiry_length_s))?;
            put(&mut s, 1, uv(self.breadcrumb))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(ArmFailSafe {
                expiry_length_s: required_uint(s, 0)?,
                breadcrumb: required_uint(s, 1)?,
            })
        }
    }

    /// `SetRegulatoryConfig` (`0x02`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SetRegulatoryConfig {
        /// The location.
        pub new_regulatory_config: RegulatoryLocation,
        /// The country.
        pub country_code: CountryCode,
        /// Breadcrumb.
        pub breadcrumb: u64,
    }

    impl crate::clusters::UntimedCommand for SetRegulatoryConfig {}

    impl ClusterCommand for SetRegulatoryConfig {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x02);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.new_regulatory_config.raw()))?;
            put(
                &mut s,
                1,
                TlvValue::Utf8(self.country_code.as_str().to_owned()),
            )?;
            put(&mut s, 2, uv(self.breadcrumb))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            let country = s
                .context(1)
                .and_then(TlvValue::as_str)
                .and_then(CountryCode::new)
                .ok_or(FieldError::Invalid(1))?;
            Ok(SetRegulatoryConfig {
                new_regulatory_config: ranged(s, 0, RegulatoryLocation::from_raw)?,
                country_code: country,
                breadcrumb: required_uint(s, 2)?,
            })
        }
    }

    no_field_command!(
        /// `CommissioningComplete` (`0x04`), sent over CASE to end commissioning.
        CommissioningComplete,
        ID,
        0x04,
        false
    );

    macro_rules! commissioning_response {
        ($(#[$doc:meta])* $name:ident, $command:expr) => {
            $(#[$doc])*
            #[derive(Debug, Clone, PartialEq, Eq)]
            pub struct $name {
                /// The outcome.
                pub error_code: CommissioningError,
                /// Diagnostic text, at most 128 bytes.
                pub debug_text: BoundedText<128>,
            }

            impl $name {
                /// True when the device reported success.
                pub fn is_ok(&self) -> bool {
                    self.error_code == CommissioningError::Ok
                }
            }

            impl crate::clusters::UntimedCommand for $name {}

            impl ClusterCommand for $name {
                const CLUSTER: ClusterId = ID;
                const COMMAND: CommandId = CommandId::new($command);

                fn to_fields(&self) -> Result<TlvStructure, TlvError> {
                    let mut s = TlvStructure::new();
                    put(&mut s, 0, uv(self.error_code.raw()))?;
                    put(&mut s, 1, super::text(&self.debug_text))?;
                    Ok(s)
                }

                fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
                    let code: u8 = required_uint(s, 0)?;
                    Ok($name {
                        error_code: CommissioningError::from_raw(code),
                        debug_text: field_text(s, 1)?.ok_or(FieldError::Missing(1))?,
                    })
                }
            }
        };
    }

    commissioning_response!(
        /// `ArmFailSafeResponse` (`0x01`).
        ArmFailSafeResponse,
        0x01
    );
    commissioning_response!(
        /// `SetRegulatoryConfigResponse` (`0x03`).
        SetRegulatoryConfigResponse,
        0x03
    );
    commissioning_response!(
        /// `CommissioningCompleteResponse` (`0x05`).
        CommissioningCompleteResponse,
        0x05
    );

    /// `BasicCommissioningInfo`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BasicCommissioningInfo {
        /// Default fail-safe length.
        pub fail_safe_expiry_length_s: u16,
        /// Most cumulative fail-safe time.
        pub max_cumulative_failsafe_s: u16,
    }

    /// A General Commissioning attribute value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum GeneralCommissioningAttribute {
        /// `Breadcrumb`.
        Breadcrumb(u64),
        /// `BasicCommissioningInfo`.
        BasicCommissioningInfo(BasicCommissioningInfo),
        /// `RegulatoryConfig`.
        RegulatoryConfig(RegulatoryLocation),
        /// `LocationCapability`.
        LocationCapability(RegulatoryLocation),
        /// `SupportsConcurrentConnection`.
        SupportsConcurrentConnection(bool),
    }

    impl ClusterAttribute for GeneralCommissioningAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::GeneralCommissioningAttribute as A;
            match self {
                A::Breadcrumb(_) => BREADCRUMB,
                A::BasicCommissioningInfo(_) => BASIC_COMMISSIONING_INFO,
                A::RegulatoryConfig(_) => REGULATORY_CONFIG,
                A::LocationCapability(_) => LOCATION_CAPABILITY,
                A::SupportsConcurrentConnection(_) => SUPPORTS_CONCURRENT_CONNECTION,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::GeneralCommissioningAttribute as A;
            match self {
                A::Breadcrumb(v) => uv(*v),
                A::BasicCommissioningInfo(info) => {
                    let s = TlvStructure::new()
                        .with(TlvTag::Context(0), uv(info.fail_safe_expiry_length_s))
                        .and_then(|s| {
                            s.with(TlvTag::Context(1), uv(info.max_cumulative_failsafe_s))
                        });
                    TlvValue::Structure(s.unwrap_or_default())
                }
                A::RegulatoryConfig(l) | A::LocationCapability(l) => uv(l.raw()),
                A::SupportsConcurrentConnection(b) => TlvValue::Bool(*b),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::GeneralCommissioningAttribute as A;
            Ok(Some(match id {
                BREADCRUMB => A::Breadcrumb(attr_uint(v, id)?),
                BASIC_COMMISSIONING_INFO => {
                    let s = v.as_structure().ok_or(bad(id))?;
                    let expiry = required_uint(s, 0).map_err(|_| bad(id))?;
                    // Optional in Matter 1.0 devices; default to the expiry length.
                    let max = optional_uint(s, 1).map_err(|_| bad(id))?.unwrap_or(expiry);
                    A::BasicCommissioningInfo(BasicCommissioningInfo {
                        fail_safe_expiry_length_s: expiry,
                        max_cumulative_failsafe_s: max,
                    })
                }
                REGULATORY_CONFIG => {
                    A::RegulatoryConfig(attr_ranged(v, id, RegulatoryLocation::from_raw)?)
                }
                LOCATION_CAPABILITY => {
                    A::LocationCapability(attr_ranged(v, id, RegulatoryLocation::from_raw)?)
                }
                SUPPORTS_CONCURRENT_CONNECTION => {
                    A::SupportsConcurrentConnection(attr_bool(v, id)?)
                }
                _ => return Ok(None),
            }))
        }
    }
}

/// Operational Credentials (`0x003E`).
pub mod operational_credentials {
    use super::{
        attr_array, attr_ranged, attr_text, attr_uint, bad, bounded_bytes, field_text, fixed_bytes,
        put, ranged, uv, BoundedText, ClusterAttribute, ClusterCommand, ClusterError, FabricIndex,
    };
    use crate::crypto::{EcdsaSignature, P256PublicKey};
    use crate::ids::{FabricId, NodeId, VendorId};
    use crate::im::field::{
        optional_bool, optional_bytes, optional_uint, required_bytes, required_uint,
    };
    use crate::im::{AttributeId, ClusterId, CommandId, FieldError};
    use crate::secret::Ipk;
    use crate::tlv::{TlvError, TlvStructure, TlvTag, TlvValue};

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x003E);

    /// `Fabrics`.
    pub const FABRICS: AttributeId = AttributeId::new(0x0001);
    /// `SupportedFabrics`.
    pub const SUPPORTED_FABRICS: AttributeId = AttributeId::new(0x0002);
    /// `CommissionedFabrics`.
    pub const COMMISSIONED_FABRICS: AttributeId = AttributeId::new(0x0003);
    /// `TrustedRootCertificates`.
    pub const TRUSTED_ROOT_CERTIFICATES: AttributeId = AttributeId::new(0x0004);
    /// `CurrentFabricIndex`.
    pub const CURRENT_FABRIC_INDEX: AttributeId = AttributeId::new(0x0005);

    /// Largest attestation or NOCSR elements blob.
    pub const MAX_ELEMENTS_LEN: usize = 900;
    /// Largest Matter certificate (TLV) or DAC/PAI (DER).
    pub const MAX_CERT_LEN: usize = 600;

    fn signature(s: &TlvStructure, tag: u8) -> Result<EcdsaSignature, ClusterError> {
        EcdsaSignature::from_raw(required_bytes(s, tag)?)
            .map_err(|_| ClusterError::Field(FieldError::Invalid(tag)))
    }

    /// `AttestationRequest` (`0x00`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AttestationRequest {
        /// A fresh 32-byte nonce.
        pub attestation_nonce: [u8; 32],
    }

    impl crate::clusters::UntimedCommand for AttestationRequest {}

    impl ClusterCommand for AttestationRequest {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x00);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, TlvValue::Bytes(self.attestation_nonce.to_vec()))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(AttestationRequest {
                attestation_nonce: fixed_bytes(s, 0)?,
            })
        }
    }

    /// `AttestationResponse` (`0x01`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AttestationResponse {
        /// `AttestationElements` TLV.
        pub attestation_elements: Vec<u8>,
        /// Signature by the DAC key over the elements and the attestation challenge.
        pub attestation_signature: EcdsaSignature,
    }

    impl crate::clusters::UntimedCommand for AttestationResponse {}

    impl ClusterCommand for AttestationResponse {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x01);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(
                &mut s,
                0,
                TlvValue::Bytes(self.attestation_elements.clone()),
            )?;
            put(
                &mut s,
                1,
                TlvValue::Bytes(self.attestation_signature.to_raw().to_vec()),
            )?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(AttestationResponse {
                attestation_elements: bounded_bytes(s, 0, MAX_ELEMENTS_LEN)?,
                attestation_signature: signature(s, 1)?,
            })
        }
    }

    /// `CertificateChainTypeEnum`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum CertificateType {
        /// The device attestation certificate.
        Dac,
        /// The product attestation intermediate.
        Pai,
    }

    impl CertificateType {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                1 => Some(CertificateType::Dac),
                2 => Some(CertificateType::Pai),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                CertificateType::Dac => 1,
                CertificateType::Pai => 2,
            }
        }
    }

    /// `CertificateChainRequest` (`0x02`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CertificateChainRequest {
        /// Which certificate.
        pub certificate_type: CertificateType,
    }

    impl crate::clusters::UntimedCommand for CertificateChainRequest {}

    impl ClusterCommand for CertificateChainRequest {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x02);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.certificate_type.raw()))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(CertificateChainRequest {
                certificate_type: ranged(s, 0, CertificateType::from_raw)?,
            })
        }
    }

    /// `CertificateChainResponse` (`0x03`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CertificateChainResponse {
        /// The DER certificate.
        pub certificate: Vec<u8>,
    }

    impl crate::clusters::UntimedCommand for CertificateChainResponse {}

    impl ClusterCommand for CertificateChainResponse {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x03);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, TlvValue::Bytes(self.certificate.clone()))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(CertificateChainResponse {
                certificate: bounded_bytes(s, 0, MAX_CERT_LEN)?,
            })
        }
    }

    /// `CSRRequest` (`0x04`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CsrRequest {
        /// A fresh 32-byte nonce.
        pub csr_nonce: [u8; 32],
        /// True for `UpdateNOC` rather than `AddNOC`.
        pub is_for_update_noc: Option<bool>,
    }

    impl crate::clusters::UntimedCommand for CsrRequest {}

    impl ClusterCommand for CsrRequest {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x04);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, TlvValue::Bytes(self.csr_nonce.to_vec()))?;
            if let Some(b) = self.is_for_update_noc {
                put(&mut s, 1, TlvValue::Bool(b))?;
            }
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(CsrRequest {
                csr_nonce: fixed_bytes(s, 0)?,
                is_for_update_noc: optional_bool(s, 1)?,
            })
        }
    }

    /// `CSRResponse` (`0x05`); check it with [`crate::cert::verify_csr_response`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CsrResponse {
        /// `NOCSRElements` TLV.
        pub nocsr_elements: Vec<u8>,
        /// Signature by the DAC key.
        pub attestation_signature: EcdsaSignature,
    }

    impl crate::clusters::UntimedCommand for CsrResponse {}

    impl ClusterCommand for CsrResponse {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x05);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, TlvValue::Bytes(self.nocsr_elements.clone()))?;
            put(
                &mut s,
                1,
                TlvValue::Bytes(self.attestation_signature.to_raw().to_vec()),
            )?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(CsrResponse {
                nocsr_elements: bounded_bytes(s, 0, MAX_ELEMENTS_LEN)?,
                attestation_signature: signature(s, 1)?,
            })
        }
    }

    /// `AddNOC` (`0x06`). Carries the IPK epoch key, so it is zeroized and redacted.
    #[derive(Debug, Clone)]
    pub struct AddNoc {
        /// The node's NOC, Matter TLV.
        pub noc_value: Vec<u8>,
        /// The ICAC, if any.
        pub icac_value: Option<Vec<u8>>,
        /// The IPK epoch key.
        pub ipk_value: Ipk,
        /// The administrator subject (a node id or CASE Authenticated Tag).
        pub case_admin_subject: u64,
        /// The administrator's vendor id.
        pub admin_vendor_id: VendorId,
    }

    impl crate::clusters::UntimedCommand for AddNoc {}

    impl ClusterCommand for AddNoc {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x06);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, TlvValue::Bytes(self.noc_value.clone()))?;
            if let Some(icac) = &self.icac_value {
                put(&mut s, 1, TlvValue::Bytes(icac.clone()))?;
            }
            put(
                &mut s,
                2,
                TlvValue::Bytes(self.ipk_value.expose_secret().to_vec()),
            )?;
            put(&mut s, 3, uv(self.case_admin_subject))?;
            put(&mut s, 4, uv(self.admin_vendor_id.get()))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            let icac_value = optional_bytes(s, 1)?
                .map(|b| {
                    if b.len() > MAX_CERT_LEN {
                        Err(ClusterError::Field(FieldError::Invalid(1)))
                    } else {
                        Ok(b.to_vec())
                    }
                })
                .transpose()?;
            Ok(AddNoc {
                noc_value: bounded_bytes(s, 0, MAX_CERT_LEN)?,
                icac_value,
                ipk_value: Ipk::from_slice(required_bytes(s, 2)?).ok_or(FieldError::Invalid(2))?,
                case_admin_subject: required_uint(s, 3)?,
                admin_vendor_id: VendorId::new(required_uint(s, 4)?),
            })
        }
    }

    /// `NodeOperationalCertStatusEnum`. Codes this crate does not know are kept.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum NocStatus {
        /// Success.
        Ok,
        /// The public key does not match the CSR.
        InvalidPublicKey,
        /// The node id is invalid.
        InvalidNodeOpId,
        /// The NOC is invalid.
        InvalidNoc,
        /// No CSR was requested.
        MissingCsr,
        /// No fabric slot left.
        TableFull,
        /// The admin subject is invalid.
        InvalidAdminSubject,
        /// The fabric already exists.
        FabricConflict,
        /// The label is in use.
        LabelConflict,
        /// The fabric index is invalid.
        InvalidFabricIndex,
        /// A code from a newer specification.
        Other(u8),
    }

    impl NocStatus {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Self {
            match raw {
                0 => NocStatus::Ok,
                1 => NocStatus::InvalidPublicKey,
                2 => NocStatus::InvalidNodeOpId,
                3 => NocStatus::InvalidNoc,
                4 => NocStatus::MissingCsr,
                5 => NocStatus::TableFull,
                6 => NocStatus::InvalidAdminSubject,
                9 => NocStatus::FabricConflict,
                10 => NocStatus::LabelConflict,
                11 => NocStatus::InvalidFabricIndex,
                other => NocStatus::Other(other),
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                NocStatus::Ok => 0,
                NocStatus::InvalidPublicKey => 1,
                NocStatus::InvalidNodeOpId => 2,
                NocStatus::InvalidNoc => 3,
                NocStatus::MissingCsr => 4,
                NocStatus::TableFull => 5,
                NocStatus::InvalidAdminSubject => 6,
                NocStatus::FabricConflict => 9,
                NocStatus::LabelConflict => 10,
                NocStatus::InvalidFabricIndex => 11,
                NocStatus::Other(v) => v,
            }
        }
    }

    /// `NOCResponse` (`0x08`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NocResponse {
        /// The outcome.
        pub status_code: NocStatus,
        /// The new fabric's index, on success.
        pub fabric_index: Option<FabricIndex>,
        /// Diagnostic text.
        pub debug_text: Option<BoundedText<128>>,
    }

    impl crate::clusters::UntimedCommand for NocResponse {}

    impl ClusterCommand for NocResponse {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x08);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.status_code.raw()))?;
            if let Some(i) = self.fabric_index {
                put(&mut s, 1, uv(i.get()))?;
            }
            if let Some(t) = &self.debug_text {
                put(&mut s, 2, super::text(t))?;
            }
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            let code: u8 = required_uint(s, 0)?;
            let fabric_index = optional_uint::<u8>(s, 1)?
                .map(|raw| FabricIndex::new(raw).ok_or(FieldError::Invalid(1)))
                .transpose()?;
            Ok(NocResponse {
                status_code: NocStatus::from_raw(code),
                fabric_index,
                debug_text: field_text(s, 2)?,
            })
        }
    }

    /// `UpdateFabricLabel` (`0x09`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UpdateFabricLabel {
        /// Human-readable fabric label, at most 32 UTF-8 bytes.
        pub label: BoundedText<32>,
    }

    impl crate::clusters::UntimedCommand for UpdateFabricLabel {}

    impl ClusterCommand for UpdateFabricLabel {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x09);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, super::text(&self.label))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(UpdateFabricLabel {
                label: field_text(s, 0)?.ok_or(FieldError::Missing(0))?,
            })
        }
    }

    /// `RemoveFabric` (`0x0A`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RemoveFabric {
        /// The fabric to remove.
        pub fabric_index: FabricIndex,
    }

    impl crate::clusters::UntimedCommand for RemoveFabric {}

    impl ClusterCommand for RemoveFabric {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x0A);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.fabric_index.get()))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(RemoveFabric {
                fabric_index: ranged(s, 0, FabricIndex::new)?,
            })
        }
    }

    /// `AddTrustedRootCertificate` (`0x0B`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AddTrustedRootCertificate {
        /// The RCAC, Matter TLV.
        pub root_ca_certificate: Vec<u8>,
    }

    impl crate::clusters::UntimedCommand for AddTrustedRootCertificate {}

    impl ClusterCommand for AddTrustedRootCertificate {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x0B);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, TlvValue::Bytes(self.root_ca_certificate.clone()))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(AddTrustedRootCertificate {
                root_ca_certificate: bounded_bytes(s, 0, MAX_CERT_LEN)?,
            })
        }
    }

    /// `FabricDescriptorStruct`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FabricDescriptor {
        /// The fabric's root public key.
        pub root_public_key: P256PublicKey,
        /// The administrator's vendor id.
        pub vendor_id: VendorId,
        /// The fabric id.
        pub fabric_id: FabricId,
        /// The node's id on that fabric.
        pub node_id: NodeId,
        /// The fabric label.
        pub label: BoundedText<32>,
        /// The fabric index.
        pub fabric_index: FabricIndex,
    }

    const FABRIC_INDEX_TAG: u8 = 0xFE;

    impl FabricDescriptor {
        fn decode(v: &TlvValue, id: AttributeId) -> Result<Self, ClusterError> {
            let s = v.as_structure().ok_or(bad(id))?;
            let uint = |tag: u8| -> Result<u64, ClusterError> {
                attr_uint(s.context(tag).ok_or(bad(id))?, id)
            };
            Ok(FabricDescriptor {
                root_public_key: s
                    .context(1)
                    .and_then(TlvValue::as_bytes)
                    .and_then(|b| P256PublicKey::from_uncompressed(b).ok())
                    .ok_or(bad(id))?,
                vendor_id: VendorId::new(u16::try_from(uint(2)?).map_err(|_| bad(id))?),
                fabric_id: FabricId::new(uint(3)?).map_err(|_| bad(id))?,
                node_id: NodeId::new(uint(4)?).map_err(|_| bad(id))?,
                label: attr_text(s.context(5).ok_or(bad(id))?, id)?,
                fabric_index: attr_ranged(
                    s.context(FABRIC_INDEX_TAG).ok_or(bad(id))?,
                    id,
                    FabricIndex::new,
                )?,
            })
        }

        fn encode(&self) -> TlvValue {
            let build = || -> Result<TlvStructure, TlvError> {
                let mut s = TlvStructure::new();
                put(
                    &mut s,
                    1,
                    TlvValue::Bytes(self.root_public_key.to_bytes().to_vec()),
                )?;
                put(&mut s, 2, uv(self.vendor_id.get()))?;
                put(&mut s, 3, uv(self.fabric_id.get()))?;
                put(&mut s, 4, uv(self.node_id.get()))?;
                put(&mut s, 5, super::text(&self.label))?;
                s.push(
                    TlvTag::Context(FABRIC_INDEX_TAG),
                    uv(self.fabric_index.get()),
                )?;
                Ok(s)
            };
            TlvValue::Structure(build().unwrap_or_default())
        }
    }

    /// An Operational Credentials attribute value.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum OperationalCredentialsAttribute {
        /// `Fabrics`.
        Fabrics(Vec<FabricDescriptor>),
        /// `SupportedFabrics` (5 to 254).
        SupportedFabrics(u8),
        /// `CommissionedFabrics`.
        CommissionedFabrics(u8),
        /// `TrustedRootCertificates`, Matter TLV.
        TrustedRootCertificates(Vec<Vec<u8>>),
        /// `CurrentFabricIndex` (0 over PASE before `AddNOC`).
        CurrentFabricIndex(u8),
    }

    impl ClusterAttribute for OperationalCredentialsAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::OperationalCredentialsAttribute as A;
            match self {
                A::Fabrics(_) => FABRICS,
                A::SupportedFabrics(_) => SUPPORTED_FABRICS,
                A::CommissionedFabrics(_) => COMMISSIONED_FABRICS,
                A::TrustedRootCertificates(_) => TRUSTED_ROOT_CERTIFICATES,
                A::CurrentFabricIndex(_) => CURRENT_FABRIC_INDEX,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::OperationalCredentialsAttribute as A;
            match self {
                A::Fabrics(list) => {
                    TlvValue::Array(list.iter().map(FabricDescriptor::encode).collect())
                }
                A::SupportedFabrics(n) | A::CommissionedFabrics(n) | A::CurrentFabricIndex(n) => {
                    uv(*n)
                }
                A::TrustedRootCertificates(list) => {
                    TlvValue::Array(list.iter().cloned().map(TlvValue::Bytes).collect())
                }
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::OperationalCredentialsAttribute as A;
            Ok(Some(match id {
                FABRICS => A::Fabrics(
                    attr_array(v, id)?
                        .iter()
                        .map(|f| FabricDescriptor::decode(f, id))
                        .collect::<Result<_, _>>()?,
                ),
                SUPPORTED_FABRICS => A::SupportedFabrics(attr_ranged(v, id, |n: u8| {
                    (5..=254).contains(&n).then_some(n)
                })?),
                COMMISSIONED_FABRICS => A::CommissionedFabrics(attr_uint(v, id)?),
                TRUSTED_ROOT_CERTIFICATES => A::TrustedRootCertificates(
                    attr_array(v, id)?
                        .iter()
                        .map(|c| {
                            c.as_bytes()
                                .filter(|b| b.len() <= MAX_CERT_LEN)
                                .map(<[u8]>::to_vec)
                                .ok_or(bad(id))
                        })
                        .collect::<Result<_, _>>()?,
                ),
                CURRENT_FABRIC_INDEX => {
                    A::CurrentFabricIndex(attr_ranged(v, id, |n: u8| (n != 0xFF).then_some(n))?)
                }
                _ => return Ok(None),
            }))
        }
    }
}

/// Administrator Commissioning (`0x003C`). Every command is timed.
pub mod administrator_commissioning {
    use super::{
        attr_nullable, attr_ranged, fixed_bytes, put, ranged, uv, ClusterAttribute, ClusterCommand,
        ClusterError, FabricIndex,
    };
    use crate::ids::VendorId;
    use crate::im::field::required_bytes;
    use crate::im::{AttributeId, ClusterId, CommandId, FieldError};
    use crate::onboarding::Discriminator;
    use crate::secure_channel::{Pbkdf2Iterations, Pbkdf2Salt};
    use crate::spake2p::VerifierSecrets;
    use crate::tlv::{TlvError, TlvStructure, TlvValue};

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x003C);

    /// `WindowStatus`.
    pub const WINDOW_STATUS: AttributeId = AttributeId::new(0x0000);
    /// `AdminFabricIndex`.
    pub const ADMIN_FABRIC_INDEX: AttributeId = AttributeId::new(0x0001);
    /// `AdminVendorId`.
    pub const ADMIN_VENDOR_ID: AttributeId = AttributeId::new(0x0002);

    bounded_uint!(
        /// How long a commissioning window stays open: 180 to 900 seconds.
        CommissioningTimeout,
        u16,
        180,
        900
    );

    /// `OpenCommissioningWindow` (`0x00`): an enhanced window with a fresh passcode
    /// verifier, so another ecosystem can join. Timed.
    #[derive(Debug, Clone)]
    pub struct OpenCommissioningWindow {
        /// How long the window stays open.
        pub commissioning_timeout: CommissioningTimeout,
        /// The SPAKE2+ verifier (`w0 || L`) for the new passcode.
        pub pake_passcode_verifier: VerifierSecrets,
        /// The discriminator the node advertises.
        pub discriminator: Discriminator,
        /// PBKDF2 iterations.
        pub iterations: Pbkdf2Iterations,
        /// PBKDF2 salt.
        pub salt: Pbkdf2Salt,
    }

    impl crate::clusters::TimedCommand for OpenCommissioningWindow {}

    impl ClusterCommand for OpenCommissioningWindow {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x00);
        const TIMED: bool = true;

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.commissioning_timeout.get()))?;
            put(
                &mut s,
                1,
                TlvValue::Bytes(self.pake_passcode_verifier.to_bytes().to_vec()),
            )?;
            put(&mut s, 2, uv(self.discriminator.get()))?;
            put(&mut s, 3, uv(self.iterations.get()))?;
            put(&mut s, 4, TlvValue::Bytes(self.salt.as_bytes().to_vec()))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            let verifier: [u8; VerifierSecrets::SERIALIZED_LEN] = fixed_bytes(s, 1)?;
            Ok(OpenCommissioningWindow {
                commissioning_timeout: ranged(s, 0, CommissioningTimeout::new)?,
                pake_passcode_verifier: VerifierSecrets::from_bytes(&verifier)
                    .map_err(|_| FieldError::Invalid(1))?,
                discriminator: ranged(s, 2, |raw: u16| Discriminator::new(raw).ok())?,
                iterations: ranged(s, 3, Pbkdf2Iterations::new)?,
                salt: Pbkdf2Salt::new(required_bytes(s, 4)?).ok_or(FieldError::Invalid(4))?,
            })
        }
    }

    /// `OpenBasicCommissioningWindow` (`0x01`): reopen with the original passcode. Timed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct OpenBasicCommissioningWindow {
        /// How long the window stays open.
        pub commissioning_timeout: CommissioningTimeout,
    }

    impl crate::clusters::TimedCommand for OpenBasicCommissioningWindow {}

    impl ClusterCommand for OpenBasicCommissioningWindow {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x01);
        const TIMED: bool = true;

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.commissioning_timeout.get()))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(OpenBasicCommissioningWindow {
                commissioning_timeout: ranged(s, 0, CommissioningTimeout::new)?,
            })
        }
    }

    no_field_command!(
        /// `RevokeCommissioning` (`0x02`): close an open window. Timed.
        RevokeCommissioning,
        ID,
        0x02,
        true
    );

    /// `CommissioningWindowStatusEnum`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum WindowStatus {
        /// Closed.
        NotOpen,
        /// An enhanced window is open.
        EnhancedOpen,
        /// A basic window is open.
        BasicOpen,
    }

    impl WindowStatus {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(WindowStatus::NotOpen),
                1 => Some(WindowStatus::EnhancedOpen),
                2 => Some(WindowStatus::BasicOpen),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                WindowStatus::NotOpen => 0,
                WindowStatus::EnhancedOpen => 1,
                WindowStatus::BasicOpen => 2,
            }
        }
    }

    /// An Administrator Commissioning attribute value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AdministratorCommissioningAttribute {
        /// `WindowStatus`.
        WindowStatus(WindowStatus),
        /// `AdminFabricIndex` (null when no window is open).
        AdminFabricIndex(Option<FabricIndex>),
        /// `AdminVendorId` (null when no window is open).
        AdminVendorId(Option<VendorId>),
    }

    impl ClusterAttribute for AdministratorCommissioningAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::AdministratorCommissioningAttribute as A;
            match self {
                A::WindowStatus(_) => WINDOW_STATUS,
                A::AdminFabricIndex(_) => ADMIN_FABRIC_INDEX,
                A::AdminVendorId(_) => ADMIN_VENDOR_ID,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::AdministratorCommissioningAttribute as A;
            match self {
                A::WindowStatus(w) => uv(w.raw()),
                A::AdminFabricIndex(i) => super::nullable(i.map(FabricIndex::get)),
                A::AdminVendorId(v) => super::nullable(v.map(VendorId::get)),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::AdministratorCommissioningAttribute as A;
            Ok(Some(match id {
                WINDOW_STATUS => A::WindowStatus(attr_ranged(v, id, WindowStatus::from_raw)?),
                ADMIN_FABRIC_INDEX => A::AdminFabricIndex(attr_nullable(v, id, FabricIndex::new)?),
                ADMIN_VENDOR_ID => {
                    A::AdminVendorId(attr_nullable(v, id, |raw: u16| Some(VendorId::new(raw)))?)
                }
                _ => return Ok(None),
            }))
        }
    }
}

/// Identify (`0x0003`).
pub mod identify {
    use super::{attr_uint, put, uv, ClusterAttribute, ClusterCommand, ClusterError};
    use crate::im::field::required_uint;
    use crate::im::{AttributeId, ClusterId, CommandId};
    use crate::tlv::{TlvError, TlvStructure, TlvValue};

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0003);
    /// Alias for [`ID`].
    pub const CLUSTER_ID: ClusterId = ID;

    /// `IdentifyTime` (`uint16`, seconds remaining).
    pub const IDENTIFY_TIME: AttributeId = AttributeId::new(0x0000);
    /// `IdentifyType` (`IdentifyTypeEnum`, `u8`).
    pub const IDENTIFY_TYPE: AttributeId = AttributeId::new(0x0001);

    /// `Identify` (`0x00`): start or stop identifying for `identify_time` seconds (`0` stops).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Identify {
        /// Seconds to identify (`0` stops identifying).
        pub identify_time: u16,
    }

    impl crate::clusters::UntimedCommand for Identify {}

    impl ClusterCommand for Identify {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x00);
        const TIMED: bool = false;

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.identify_time))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(Identify {
                identify_time: required_uint(s, 0)?,
            })
        }
    }

    /// `TriggerEffect` (`0x40`): play a predefined identify effect on the device.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TriggerEffect {
        /// `EffectIdentifierEnum` (`0x00` Blink, `0x01` Breathe, `0x02` Okay, `0x0B` ChannelChange, `0xFE` FinishEffect, `0xFF` StopEffect).
        pub effect_identifier: u8,
        /// `EffectVariantEnum` (`0x00` Default).
        pub effect_variant: u8,
    }

    impl crate::clusters::UntimedCommand for TriggerEffect {}

    impl ClusterCommand for TriggerEffect {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x40);
        const TIMED: bool = false;

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.effect_identifier))?;
            put(&mut s, 1, uv(self.effect_variant))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(TriggerEffect {
                effect_identifier: required_uint(s, 0)?,
                effect_variant: required_uint(s, 1)?,
            })
        }
    }

    /// An Identify attribute value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum IdentifyAttribute {
        /// `IdentifyTime` (`0x0000`), seconds remaining.
        IdentifyTime(u16),
        /// `IdentifyType` (`0x0001`), raw `IdentifyTypeEnum`.
        IdentifyType(u8),
    }

    impl ClusterAttribute for IdentifyAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            match self {
                IdentifyAttribute::IdentifyTime(_) => IDENTIFY_TIME,
                IdentifyAttribute::IdentifyType(_) => IDENTIFY_TYPE,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            match self {
                IdentifyAttribute::IdentifyTime(v) => uv(*v),
                IdentifyAttribute::IdentifyType(v) => uv(*v),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            Ok(Some(match id {
                IDENTIFY_TIME => IdentifyAttribute::IdentifyTime(attr_uint(v, id)?),
                IDENTIFY_TYPE => IdentifyAttribute::IdentifyType(attr_uint(v, id)?),
                _ => return Ok(None),
            }))
        }
    }
}

/// On/Off (`0x0006`).
pub mod on_off {
    use super::{
        attr_bool, attr_nullable, attr_uint, put, uv, ClusterAttribute, ClusterCommand,
        ClusterError,
    };
    use crate::im::field::required_uint;
    use crate::im::{AttributeId, ClusterId, CommandId, FieldError};
    use crate::tlv::{TlvError, TlvStructure, TlvValue};

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0006);

    /// `OnOff`.
    pub const ON_OFF: AttributeId = AttributeId::new(0x0000);
    /// `GlobalSceneControl`.
    pub const GLOBAL_SCENE_CONTROL: AttributeId = AttributeId::new(0x4000);
    /// `OnTime`.
    pub const ON_TIME: AttributeId = AttributeId::new(0x4001);
    /// `OffWaitTime`.
    pub const OFF_WAIT_TIME: AttributeId = AttributeId::new(0x4002);
    /// `StartUpOnOff`.
    pub const START_UP_ON_OFF: AttributeId = AttributeId::new(0x4003);

    no_field_command!(
        /// `Off` (`0x00`).
        Off,
        ID,
        0x00,
        false
    );
    no_field_command!(
        /// `On` (`0x01`).
        On,
        ID,
        0x01,
        false
    );
    no_field_command!(
        /// `Toggle` (`0x02`).
        Toggle,
        ID,
        0x02,
        false
    );

    /// `OnWithTimedOff` (`0x42`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct OnWithTimedOff {
        /// Accept the command only when the device is on.
        pub accept_only_when_on: bool,
        /// On time, tenths of a second.
        pub on_time: u16,
        /// Off wait time, tenths of a second.
        pub off_wait_time: u16,
    }

    impl crate::clusters::UntimedCommand for OnWithTimedOff {}

    impl ClusterCommand for OnWithTimedOff {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x42);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(u8::from(self.accept_only_when_on)))?;
            put(&mut s, 1, uv(self.on_time))?;
            put(&mut s, 2, uv(self.off_wait_time))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            let control: u8 = required_uint(s, 0)?;
            if control & !0x01 != 0 {
                return Err(FieldError::Invalid(0).into());
            }
            Ok(OnWithTimedOff {
                accept_only_when_on: control & 0x01 != 0,
                on_time: required_uint(s, 1)?,
                off_wait_time: required_uint(s, 2)?,
            })
        }
    }

    /// `StartUpOnOffEnum`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum StartUpOnOff {
        /// Off at power-up.
        Off,
        /// On at power-up.
        On,
        /// The opposite of the previous state.
        Toggle,
    }

    impl StartUpOnOff {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(StartUpOnOff::Off),
                1 => Some(StartUpOnOff::On),
                2 => Some(StartUpOnOff::Toggle),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                StartUpOnOff::Off => 0,
                StartUpOnOff::On => 1,
                StartUpOnOff::Toggle => 2,
            }
        }
    }

    /// An On/Off attribute value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OnOffAttribute {
        /// `OnOff`.
        OnOff(bool),
        /// `GlobalSceneControl`.
        GlobalSceneControl(bool),
        /// `OnTime`.
        OnTime(u16),
        /// `OffWaitTime`.
        OffWaitTime(u16),
        /// `StartUpOnOff` (null keeps the previous state).
        StartUpOnOff(Option<StartUpOnOff>),
    }

    impl ClusterAttribute for OnOffAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            match self {
                OnOffAttribute::OnOff(_) => ON_OFF,
                OnOffAttribute::GlobalSceneControl(_) => GLOBAL_SCENE_CONTROL,
                OnOffAttribute::OnTime(_) => ON_TIME,
                OnOffAttribute::OffWaitTime(_) => OFF_WAIT_TIME,
                OnOffAttribute::StartUpOnOff(_) => START_UP_ON_OFF,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            match self {
                OnOffAttribute::OnOff(b) | OnOffAttribute::GlobalSceneControl(b) => {
                    TlvValue::Bool(*b)
                }
                OnOffAttribute::OnTime(v) | OnOffAttribute::OffWaitTime(v) => uv(*v),
                OnOffAttribute::StartUpOnOff(v) => super::nullable(v.map(StartUpOnOff::raw)),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            Ok(Some(match id {
                ON_OFF => OnOffAttribute::OnOff(attr_bool(v, id)?),
                GLOBAL_SCENE_CONTROL => OnOffAttribute::GlobalSceneControl(attr_bool(v, id)?),
                ON_TIME => OnOffAttribute::OnTime(attr_uint(v, id)?),
                OFF_WAIT_TIME => OnOffAttribute::OffWaitTime(attr_uint(v, id)?),
                START_UP_ON_OFF => {
                    OnOffAttribute::StartUpOnOff(attr_nullable(v, id, StartUpOnOff::from_raw)?)
                }
                _ => return Ok(None),
            }))
        }
    }
}

/// Level Control (`0x0008`).
pub mod level_control {
    use super::{
        attr_nullable, attr_ranged, attr_uint, nullable, nullable_field, put, ranged, uv,
        ClusterAttribute, ClusterCommand, ClusterError,
    };
    use crate::im::field::required_uint;
    use crate::im::{AttributeId, ClusterId, CommandId};
    use crate::tlv::{TlvError, TlvStructure, TlvValue};

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0008);

    /// `CurrentLevel`.
    pub const CURRENT_LEVEL: AttributeId = AttributeId::new(0x0000);
    /// `RemainingTime`.
    pub const REMAINING_TIME: AttributeId = AttributeId::new(0x0001);
    /// `MinLevel`.
    pub const MIN_LEVEL: AttributeId = AttributeId::new(0x0002);
    /// `MaxLevel`.
    pub const MAX_LEVEL: AttributeId = AttributeId::new(0x0003);
    /// `Options`.
    pub const OPTIONS: AttributeId = AttributeId::new(0x000F);
    /// `OnOffTransitionTime`.
    pub const ON_OFF_TRANSITION_TIME: AttributeId = AttributeId::new(0x0010);
    /// `OnLevel`.
    pub const ON_LEVEL: AttributeId = AttributeId::new(0x0011);
    /// `StartUpCurrentLevel`.
    pub const START_UP_CURRENT_LEVEL: AttributeId = AttributeId::new(0x4000);

    bounded_uint!(
        /// A level, `0..=254` (255 is reserved).
        Level,
        u8,
        0,
        254
    );

    /// `MoveToLevel` (`0x00`) and `MoveToLevelWithOnOff` (`0x04`) share this payload.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MoveToLevelFields {
        /// Target level.
        pub level: Level,
        /// Transition time in tenths of a second (null: the device default).
        pub transition_time: Option<u16>,
        /// `OptionsMask`.
        pub options_mask: u8,
        /// `OptionsOverride`.
        pub options_override: u8,
    }

    impl MoveToLevelFields {
        fn to_fields(self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.level.get()))?;
            put(&mut s, 1, nullable(self.transition_time))?;
            put(&mut s, 2, uv(self.options_mask))?;
            put(&mut s, 3, uv(self.options_override))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(MoveToLevelFields {
                level: ranged(s, 0, Level::new)?,
                transition_time: nullable_field(s, 1)?,
                options_mask: required_uint(s, 2)?,
                options_override: required_uint(s, 3)?,
            })
        }
    }

    /// `MoveToLevel` (`0x00`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MoveToLevel(pub MoveToLevelFields);

    /// `MoveToLevelWithOnOff` (`0x04`): also turns the light on or off with the level.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MoveToLevelWithOnOff(pub MoveToLevelFields);

    impl crate::clusters::UntimedCommand for MoveToLevel {}

    impl ClusterCommand for MoveToLevel {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x00);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            self.0.to_fields()
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            MoveToLevelFields::from_fields(s).map(MoveToLevel)
        }
    }

    impl crate::clusters::UntimedCommand for MoveToLevelWithOnOff {}

    impl ClusterCommand for MoveToLevelWithOnOff {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x04);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            self.0.to_fields()
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            MoveToLevelFields::from_fields(s).map(MoveToLevelWithOnOff)
        }
    }

    /// `MoveModeEnum` / `StepModeEnum`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Direction {
        /// Up.
        Up,
        /// Down.
        Down,
    }

    impl Direction {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(Direction::Up),
                1 => Some(Direction::Down),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                Direction::Up => 0,
                Direction::Down => 1,
            }
        }
    }

    /// `Move` (`0x01`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Move {
        /// Direction.
        pub move_mode: Direction,
        /// Units per second (null: the device default).
        pub rate: Option<u8>,
        /// `OptionsMask`.
        pub options_mask: u8,
        /// `OptionsOverride`.
        pub options_override: u8,
    }

    impl crate::clusters::UntimedCommand for Move {}

    impl ClusterCommand for Move {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x01);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.move_mode.raw()))?;
            put(&mut s, 1, nullable(self.rate))?;
            put(&mut s, 2, uv(self.options_mask))?;
            put(&mut s, 3, uv(self.options_override))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(Move {
                move_mode: ranged(s, 0, Direction::from_raw)?,
                rate: nullable_field(s, 1)?,
                options_mask: required_uint(s, 2)?,
                options_override: required_uint(s, 3)?,
            })
        }
    }

    /// `Step` (`0x02`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Step {
        /// Direction.
        pub step_mode: Direction,
        /// Step size.
        pub step_size: u8,
        /// Transition time in tenths of a second (null: as fast as possible).
        pub transition_time: Option<u16>,
        /// `OptionsMask`.
        pub options_mask: u8,
        /// `OptionsOverride`.
        pub options_override: u8,
    }

    impl crate::clusters::UntimedCommand for Step {}

    impl ClusterCommand for Step {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x02);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.step_mode.raw()))?;
            put(&mut s, 1, uv(self.step_size))?;
            put(&mut s, 2, nullable(self.transition_time))?;
            put(&mut s, 3, uv(self.options_mask))?;
            put(&mut s, 4, uv(self.options_override))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(Step {
                step_mode: ranged(s, 0, Direction::from_raw)?,
                step_size: required_uint(s, 1)?,
                transition_time: nullable_field(s, 2)?,
                options_mask: required_uint(s, 3)?,
                options_override: required_uint(s, 4)?,
            })
        }
    }

    /// `Stop` (`0x03`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Stop {
        /// `OptionsMask`.
        pub options_mask: u8,
        /// `OptionsOverride`.
        pub options_override: u8,
    }

    impl crate::clusters::UntimedCommand for Stop {}

    impl ClusterCommand for Stop {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x03);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.options_mask))?;
            put(&mut s, 1, uv(self.options_override))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(Stop {
                options_mask: required_uint(s, 0)?,
                options_override: required_uint(s, 1)?,
            })
        }
    }

    /// A Level Control attribute value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LevelControlAttribute {
        /// `CurrentLevel` (null: unknown).
        CurrentLevel(Option<Level>),
        /// `RemainingTime`.
        RemainingTime(u16),
        /// `MinLevel`.
        MinLevel(Level),
        /// `MaxLevel`.
        MaxLevel(Level),
        /// `Options`.
        Options(u8),
        /// `OnOffTransitionTime`.
        OnOffTransitionTime(u16),
        /// `OnLevel` (null: the previous level).
        OnLevel(Option<Level>),
        /// `StartUpCurrentLevel` (null: the previous level).
        StartUpCurrentLevel(Option<u8>),
    }

    impl ClusterAttribute for LevelControlAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::LevelControlAttribute as A;
            match self {
                A::CurrentLevel(_) => CURRENT_LEVEL,
                A::RemainingTime(_) => REMAINING_TIME,
                A::MinLevel(_) => MIN_LEVEL,
                A::MaxLevel(_) => MAX_LEVEL,
                A::Options(_) => OPTIONS,
                A::OnOffTransitionTime(_) => ON_OFF_TRANSITION_TIME,
                A::OnLevel(_) => ON_LEVEL,
                A::StartUpCurrentLevel(_) => START_UP_CURRENT_LEVEL,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::LevelControlAttribute as A;
            match self {
                A::CurrentLevel(l) | A::OnLevel(l) => nullable(l.map(Level::get)),
                A::RemainingTime(v) | A::OnOffTransitionTime(v) => uv(*v),
                A::MinLevel(l) | A::MaxLevel(l) => uv(l.get()),
                A::Options(o) => uv(*o),
                A::StartUpCurrentLevel(v) => nullable(*v),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::LevelControlAttribute as A;
            Ok(Some(match id {
                CURRENT_LEVEL => A::CurrentLevel(attr_nullable(v, id, Level::new)?),
                REMAINING_TIME => A::RemainingTime(attr_uint(v, id)?),
                MIN_LEVEL => A::MinLevel(attr_ranged(v, id, Level::new)?),
                MAX_LEVEL => A::MaxLevel(attr_ranged(v, id, Level::new)?),
                OPTIONS => A::Options(attr_uint(v, id)?),
                ON_OFF_TRANSITION_TIME => A::OnOffTransitionTime(attr_uint(v, id)?),
                ON_LEVEL => A::OnLevel(attr_nullable(v, id, Level::new)?),
                START_UP_CURRENT_LEVEL => A::StartUpCurrentLevel(attr_nullable(v, id, Some)?),
                _ => return Ok(None),
            }))
        }
    }
}

/// Color Control (`0x0300`).
pub mod color_control {
    use super::{
        attr_ranged, attr_uint, put, ranged, uv, ClusterAttribute, ClusterCommand, ClusterError,
    };
    use crate::im::field::required_uint;
    use crate::im::{AttributeId, ClusterId, CommandId};
    use crate::tlv::{TlvError, TlvStructure, TlvValue};

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0300);

    /// `CurrentHue`.
    pub const CURRENT_HUE: AttributeId = AttributeId::new(0x0000);
    /// `CurrentSaturation`.
    pub const CURRENT_SATURATION: AttributeId = AttributeId::new(0x0001);
    /// `RemainingTime`.
    pub const REMAINING_TIME: AttributeId = AttributeId::new(0x0002);
    /// `CurrentX`.
    pub const CURRENT_X: AttributeId = AttributeId::new(0x0003);
    /// `CurrentY`.
    pub const CURRENT_Y: AttributeId = AttributeId::new(0x0004);
    /// `ColorTemperatureMireds`.
    pub const COLOR_TEMPERATURE_MIREDS: AttributeId = AttributeId::new(0x0007);
    /// `ColorMode`.
    pub const COLOR_MODE: AttributeId = AttributeId::new(0x0008);
    /// `Options`.
    pub const OPTIONS: AttributeId = AttributeId::new(0x000F);
    /// `EnhancedColorMode`.
    pub const ENHANCED_COLOR_MODE: AttributeId = AttributeId::new(0x4001);
    /// `ColorCapabilities`.
    pub const COLOR_CAPABILITIES: AttributeId = AttributeId::new(0x400A);
    /// `ColorTempPhysicalMinMireds`.
    pub const COLOR_TEMP_PHYSICAL_MIN_MIREDS: AttributeId = AttributeId::new(0x400B);
    /// `ColorTempPhysicalMaxMireds`.
    pub const COLOR_TEMP_PHYSICAL_MAX_MIREDS: AttributeId = AttributeId::new(0x400C);

    /// Feature map bit: hue and saturation.
    pub const FEATURE_HUE_SATURATION: u32 = 1 << 0;
    /// Feature map bit: CIE xy.
    pub const FEATURE_XY: u32 = 1 << 3;
    /// Feature map bit: colour temperature.
    pub const FEATURE_COLOR_TEMPERATURE: u32 = 1 << 4;

    bounded_uint!(
        /// Hue, `0..=254`.
        Hue,
        u8,
        0,
        254
    );
    bounded_uint!(
        /// Saturation, `0..=254`.
        Saturation,
        u8,
        0,
        254
    );
    bounded_uint!(
        /// A CIE 1931 x or y coordinate scaled by 65536, `0..=0xFEFF`.
        ColorCoordinate,
        u16,
        0,
        0xFEFF
    );
    bounded_uint!(
        /// A colour temperature in mireds, `1..=0xFEFF`.
        Mireds,
        u16,
        1,
        0xFEFF
    );

    /// `ColorModeEnum`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum ColorMode {
        /// `CurrentHue` and `CurrentSaturation`.
        HueSaturation,
        /// `CurrentX` and `CurrentY`.
        Xy,
        /// `ColorTemperatureMireds`.
        Temperature,
    }

    impl ColorMode {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(ColorMode::HueSaturation),
                1 => Some(ColorMode::Xy),
                2 => Some(ColorMode::Temperature),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                ColorMode::HueSaturation => 0,
                ColorMode::Xy => 1,
                ColorMode::Temperature => 2,
            }
        }
    }

    /// `DirectionEnum` for hue moves.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum HueDirection {
        /// The shorter way round.
        Shortest,
        /// The longer way round.
        Longest,
        /// Increasing hue.
        Up,
        /// Decreasing hue.
        Down,
    }

    impl HueDirection {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(HueDirection::Shortest),
                1 => Some(HueDirection::Longest),
                2 => Some(HueDirection::Up),
                3 => Some(HueDirection::Down),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                HueDirection::Shortest => 0,
                HueDirection::Longest => 1,
                HueDirection::Up => 2,
                HueDirection::Down => 3,
            }
        }
    }

    /// `MoveToHue` (`0x00`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MoveToHue {
        /// Target hue.
        pub hue: Hue,
        /// Which way round.
        pub direction: HueDirection,
        /// Transition time, tenths of a second.
        pub transition_time: u16,
        /// `OptionsMask`.
        pub options_mask: u8,
        /// `OptionsOverride`.
        pub options_override: u8,
    }

    impl crate::clusters::UntimedCommand for MoveToHue {}

    impl ClusterCommand for MoveToHue {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x00);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.hue.get()))?;
            put(&mut s, 1, uv(self.direction.raw()))?;
            put(&mut s, 2, uv(self.transition_time))?;
            put(&mut s, 3, uv(self.options_mask))?;
            put(&mut s, 4, uv(self.options_override))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(MoveToHue {
                hue: ranged(s, 0, Hue::new)?,
                direction: ranged(s, 1, HueDirection::from_raw)?,
                transition_time: required_uint(s, 2)?,
                options_mask: required_uint(s, 3)?,
                options_override: required_uint(s, 4)?,
            })
        }
    }

    /// `MoveToSaturation` (`0x03`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MoveToSaturation {
        /// Target saturation.
        pub saturation: Saturation,
        /// Transition time, tenths of a second.
        pub transition_time: u16,
        /// `OptionsMask`.
        pub options_mask: u8,
        /// `OptionsOverride`.
        pub options_override: u8,
    }

    impl crate::clusters::UntimedCommand for MoveToSaturation {}

    impl ClusterCommand for MoveToSaturation {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x03);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.saturation.get()))?;
            put(&mut s, 1, uv(self.transition_time))?;
            put(&mut s, 2, uv(self.options_mask))?;
            put(&mut s, 3, uv(self.options_override))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(MoveToSaturation {
                saturation: ranged(s, 0, Saturation::new)?,
                transition_time: required_uint(s, 1)?,
                options_mask: required_uint(s, 2)?,
                options_override: required_uint(s, 3)?,
            })
        }
    }

    /// `MoveToHueAndSaturation` (`0x06`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MoveToHueAndSaturation {
        /// Target hue.
        pub hue: Hue,
        /// Target saturation.
        pub saturation: Saturation,
        /// Transition time, tenths of a second.
        pub transition_time: u16,
        /// `OptionsMask`.
        pub options_mask: u8,
        /// `OptionsOverride`.
        pub options_override: u8,
    }

    impl crate::clusters::UntimedCommand for MoveToHueAndSaturation {}

    impl ClusterCommand for MoveToHueAndSaturation {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x06);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.hue.get()))?;
            put(&mut s, 1, uv(self.saturation.get()))?;
            put(&mut s, 2, uv(self.transition_time))?;
            put(&mut s, 3, uv(self.options_mask))?;
            put(&mut s, 4, uv(self.options_override))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(MoveToHueAndSaturation {
                hue: ranged(s, 0, Hue::new)?,
                saturation: ranged(s, 1, Saturation::new)?,
                transition_time: required_uint(s, 2)?,
                options_mask: required_uint(s, 3)?,
                options_override: required_uint(s, 4)?,
            })
        }
    }

    /// `MoveToColor` (`0x07`): CIE xy.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MoveToColor {
        /// Target x.
        pub color_x: ColorCoordinate,
        /// Target y.
        pub color_y: ColorCoordinate,
        /// Transition time, tenths of a second.
        pub transition_time: u16,
        /// `OptionsMask`.
        pub options_mask: u8,
        /// `OptionsOverride`.
        pub options_override: u8,
    }

    impl crate::clusters::UntimedCommand for MoveToColor {}

    impl ClusterCommand for MoveToColor {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x07);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.color_x.get()))?;
            put(&mut s, 1, uv(self.color_y.get()))?;
            put(&mut s, 2, uv(self.transition_time))?;
            put(&mut s, 3, uv(self.options_mask))?;
            put(&mut s, 4, uv(self.options_override))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(MoveToColor {
                color_x: ranged(s, 0, ColorCoordinate::new)?,
                color_y: ranged(s, 1, ColorCoordinate::new)?,
                transition_time: required_uint(s, 2)?,
                options_mask: required_uint(s, 3)?,
                options_override: required_uint(s, 4)?,
            })
        }
    }

    /// `MoveToColorTemperature` (`0x0A`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MoveToColorTemperature {
        /// Target temperature.
        pub color_temperature_mireds: Mireds,
        /// Transition time, tenths of a second.
        pub transition_time: u16,
        /// `OptionsMask`.
        pub options_mask: u8,
        /// `OptionsOverride`.
        pub options_override: u8,
    }

    impl crate::clusters::UntimedCommand for MoveToColorTemperature {}

    impl ClusterCommand for MoveToColorTemperature {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x0A);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.color_temperature_mireds.get()))?;
            put(&mut s, 1, uv(self.transition_time))?;
            put(&mut s, 2, uv(self.options_mask))?;
            put(&mut s, 3, uv(self.options_override))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(MoveToColorTemperature {
                color_temperature_mireds: ranged(s, 0, Mireds::new)?,
                transition_time: required_uint(s, 1)?,
                options_mask: required_uint(s, 2)?,
                options_override: required_uint(s, 3)?,
            })
        }
    }

    /// `StopMoveStep` (`0x47`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct StopMoveStep {
        /// `OptionsMask`.
        pub options_mask: u8,
        /// `OptionsOverride`.
        pub options_override: u8,
    }

    impl crate::clusters::UntimedCommand for StopMoveStep {}

    impl ClusterCommand for StopMoveStep {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x47);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.options_mask))?;
            put(&mut s, 1, uv(self.options_override))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(StopMoveStep {
                options_mask: required_uint(s, 0)?,
                options_override: required_uint(s, 1)?,
            })
        }
    }

    /// A Color Control attribute value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ColorControlAttribute {
        /// `CurrentHue`.
        CurrentHue(Hue),
        /// `CurrentSaturation`.
        CurrentSaturation(Saturation),
        /// `RemainingTime`.
        RemainingTime(u16),
        /// `CurrentX`.
        CurrentX(ColorCoordinate),
        /// `CurrentY`.
        CurrentY(ColorCoordinate),
        /// `ColorTemperatureMireds` (0 is allowed here before the first set).
        ColorTemperatureMireds(u16),
        /// `ColorMode`.
        ColorMode(ColorMode),
        /// `Options`.
        Options(u8),
        /// `EnhancedColorMode` (raw: adds enhanced hue).
        EnhancedColorMode(u8),
        /// `ColorCapabilities` bitmap.
        ColorCapabilities(u16),
        /// `ColorTempPhysicalMinMireds`.
        ColorTempPhysicalMinMireds(u16),
        /// `ColorTempPhysicalMaxMireds`.
        ColorTempPhysicalMaxMireds(u16),
    }

    impl ClusterAttribute for ColorControlAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::ColorControlAttribute as A;
            match self {
                A::CurrentHue(_) => CURRENT_HUE,
                A::CurrentSaturation(_) => CURRENT_SATURATION,
                A::RemainingTime(_) => REMAINING_TIME,
                A::CurrentX(_) => CURRENT_X,
                A::CurrentY(_) => CURRENT_Y,
                A::ColorTemperatureMireds(_) => COLOR_TEMPERATURE_MIREDS,
                A::ColorMode(_) => COLOR_MODE,
                A::Options(_) => OPTIONS,
                A::EnhancedColorMode(_) => ENHANCED_COLOR_MODE,
                A::ColorCapabilities(_) => COLOR_CAPABILITIES,
                A::ColorTempPhysicalMinMireds(_) => COLOR_TEMP_PHYSICAL_MIN_MIREDS,
                A::ColorTempPhysicalMaxMireds(_) => COLOR_TEMP_PHYSICAL_MAX_MIREDS,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::ColorControlAttribute as A;
            match self {
                A::CurrentHue(h) => uv(h.get()),
                A::CurrentSaturation(s) => uv(s.get()),
                A::CurrentX(c) | A::CurrentY(c) => uv(c.get()),
                A::ColorMode(m) => uv(m.raw()),
                A::Options(v) | A::EnhancedColorMode(v) => uv(*v),
                A::RemainingTime(v)
                | A::ColorTemperatureMireds(v)
                | A::ColorCapabilities(v)
                | A::ColorTempPhysicalMinMireds(v)
                | A::ColorTempPhysicalMaxMireds(v) => uv(*v),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::ColorControlAttribute as A;
            let mireds = |raw: u16| (raw <= Mireds::MAX).then_some(raw);
            Ok(Some(match id {
                CURRENT_HUE => A::CurrentHue(attr_ranged(v, id, Hue::new)?),
                CURRENT_SATURATION => A::CurrentSaturation(attr_ranged(v, id, Saturation::new)?),
                REMAINING_TIME => A::RemainingTime(attr_uint(v, id)?),
                CURRENT_X => A::CurrentX(attr_ranged(v, id, ColorCoordinate::new)?),
                CURRENT_Y => A::CurrentY(attr_ranged(v, id, ColorCoordinate::new)?),
                COLOR_TEMPERATURE_MIREDS => A::ColorTemperatureMireds(attr_ranged(v, id, mireds)?),
                COLOR_MODE => A::ColorMode(attr_ranged(v, id, ColorMode::from_raw)?),
                OPTIONS => A::Options(attr_uint(v, id)?),
                ENHANCED_COLOR_MODE => {
                    A::EnhancedColorMode(attr_ranged(v, id, |raw: u8| (raw <= 3).then_some(raw))?)
                }
                COLOR_CAPABILITIES => A::ColorCapabilities(attr_uint(v, id)?),
                COLOR_TEMP_PHYSICAL_MIN_MIREDS => {
                    A::ColorTempPhysicalMinMireds(attr_ranged(v, id, mireds)?)
                }
                COLOR_TEMP_PHYSICAL_MAX_MIREDS => {
                    A::ColorTempPhysicalMaxMireds(attr_ranged(v, id, mireds)?)
                }
                _ => return Ok(None),
            }))
        }
    }
}

pub mod home;

pub use self::home::{
    boolean_state, bridged_device_basic_information, door_lock, occupancy_sensing, power_source,
    relative_humidity_measurement, temperature_measurement, thermostat, window_covering,
    HalfPercent, Percent, Percent100ths, Temperature,
};
