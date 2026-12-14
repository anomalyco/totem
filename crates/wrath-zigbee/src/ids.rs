//! Narrow identifier and key types used on the Zigbee wire.
//!
//! Each type can only hold a value the specification allows, so code that receives one never
//! re-checks it. Constructors are the boundary: raw numbers and strings go in, a typed value or
//! an [`IdError`] comes out.

use core::fmt;
use core::str::FromStr;

use crate::wire::{equal_in_constant_time, parse_hex_byte};

/// Why a raw number, byte array or string is not a valid identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// An all-zero IEEE address names no device.
    #[error("EUI-64 00:00:00:00:00:00:00:00 names no device")]
    ZeroEui64,
    /// An all-ones IEEE address is the reserved "unknown" value.
    #[error("EUI-64 ff:ff:ff:ff:ff:ff:ff:ff is reserved")]
    BroadcastEui64,
    /// An EUI-64 string was not eight colon-separated pairs of hex digits.
    #[error("expected an EUI-64 as eight colon-separated hex pairs")]
    MalformedEui64,
    /// `0x0000` and `0xFFFF` are not usable PAN identifiers.
    #[error("PAN id {0:#06x} is reserved")]
    ReservedPanId(u16),
    /// All-zero and all-ones extended PAN identifiers are reserved.
    #[error("extended PAN id is reserved (all zeros or all ones)")]
    ReservedExtendedPanId,
    /// Zigbee on 2.4 GHz uses channels 11 to 26.
    #[error("channel {0} is not a 2.4 GHz Zigbee channel (11..=26)")]
    ChannelOutOfRange(u8),
    /// Endpoints above 240 are reserved, Green Power or broadcast.
    #[error("endpoint {0} is not 0 (ZDO) or an application endpoint (1..=240)")]
    EndpointOutOfRange(u8),
    /// Endpoint 0 is the ZDO, not an application endpoint.
    #[error("endpoint 0 is the ZDO, not an application endpoint")]
    NotApplicationEndpoint,
    /// `0xFFF8..=0xFFFF` are broadcast addresses and cannot name one node.
    #[error("short address {0:#06x} is a broadcast address")]
    NotUnicast(u16),
    /// A permit-join of 255 seconds leaves joining open forever.
    #[error("permit-join 255 opens the network forever; the maximum is 254 seconds")]
    PermitJoinForever,
    /// An all-zero key is an unset key, not a secret.
    #[error("an all-zero key is not a key")]
    ZeroKey,
    /// TX power outside what EmberZNet accepts.
    #[error("radio TX power {0} dBm is outside -20..=20")]
    TxPowerOutOfRange(i8),
}

/// A device's IEEE address (EUI-64). Never all zeros and never all ones.
///
/// Held in display order (most significant byte first); the Zigbee wire carries it little
/// endian, see [`Eui64::from_le_bytes`] and [`Eui64::to_le_bytes`]. Displays and parses as
/// lowercase colon hex, `00:12:4b:00:01:02:03:04`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Eui64([u8; 8]);

impl Eui64 {
    /// Parses a big-endian (display order) address.
    pub const fn new(bytes: [u8; 8]) -> Result<Self, IdError> {
        if u64::from_be_bytes(bytes) == 0 {
            Err(IdError::ZeroEui64)
        } else if u64::from_be_bytes(bytes) == u64::MAX {
            Err(IdError::BroadcastEui64)
        } else {
            Ok(Eui64(bytes))
        }
    }

    /// Parses an address as it appears on the wire (least significant byte first).
    pub fn from_le_bytes(mut bytes: [u8; 8]) -> Result<Self, IdError> {
        bytes.reverse();
        Self::new(bytes)
    }

    /// Parses an address from its 64-bit value.
    pub const fn from_u64(value: u64) -> Result<Self, IdError> {
        Self::new(value.to_be_bytes())
    }

    /// The address in display order.
    pub const fn to_be_bytes(self) -> [u8; 8] {
        self.0
    }

    /// The address in wire order.
    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut bytes = self.0;
        bytes.reverse();
        bytes
    }

    /// The 64-bit value.
    pub const fn as_u64(self) -> u64 {
        u64::from_be_bytes(self.0)
    }
}

impl fmt::Display for Eui64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g, h, i] = self.0;
        write!(
            f,
            "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}:{h:02x}:{i:02x}"
        )
    }
}

impl fmt::Debug for Eui64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Eui64({self})")
    }
}

impl FromStr for Eui64 {
    type Err = IdError;

    fn from_str(text: &str) -> Result<Self, IdError> {
        let mut bytes = [0u8; 8];
        let mut parts = text.split(':');
        for slot in bytes.iter_mut() {
            let part = parts.next().ok_or(IdError::MalformedEui64)?;
            *slot = parse_hex_byte(part).ok_or(IdError::MalformedEui64)?;
        }
        if parts.next().is_some() {
            return Err(IdError::MalformedEui64);
        }
        Self::new(bytes)
    }
}

/// A 16-bit network (short) address, any value the wire can carry.
///
/// `0x0000..=0xFFF7` name one node; `0xFFF8..=0xFFFF` are broadcast addresses.
/// [`ShortAddr::kind`] says which, and [`UnicastAddr`] holds only the first kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShortAddr(u16);

/// What a [`ShortAddr`] addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressKind {
    /// One node.
    Unicast(UnicastAddr),
    /// A broadcast group.
    Broadcast(Broadcast),
}

/// The broadcast address groups of the Zigbee network layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Broadcast {
    /// `0xFFFF`: every device in the PAN.
    AllDevices,
    /// `0xFFFD`: every device with its receiver on when idle.
    RxOnWhenIdle,
    /// `0xFFFC`: routers and the coordinator.
    RoutersAndCoordinator,
    /// `0xFFFB`: low-power routers.
    LowPowerRouters,
    /// `0xFFF8..=0xFFFA` and `0xFFFE`: reserved broadcast values.
    Reserved(u16),
}

impl ShortAddr {
    /// The coordinator's address, `0x0000`.
    pub const COORDINATOR: ShortAddr = ShortAddr(0x0000);
    /// Every device in the PAN.
    pub const ALL_DEVICES: ShortAddr = ShortAddr(0xFFFF);
    /// Every device with its receiver on when idle.
    pub const RX_ON_WHEN_IDLE: ShortAddr = ShortAddr(0xFFFD);
    /// Routers and the coordinator.
    pub const ROUTERS: ShortAddr = ShortAddr(0xFFFC);

    /// Wraps any wire value.
    pub const fn new(raw: u16) -> Self {
        ShortAddr(raw)
    }

    /// The raw wire value.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// True for `0xFFF8..=0xFFFF`.
    pub const fn is_broadcast(self) -> bool {
        self.0 >= 0xFFF8
    }

    /// Unicast or which broadcast group.
    pub const fn kind(self) -> AddressKind {
        match self.0 {
            0xFFFF => AddressKind::Broadcast(Broadcast::AllDevices),
            0xFFFD => AddressKind::Broadcast(Broadcast::RxOnWhenIdle),
            0xFFFC => AddressKind::Broadcast(Broadcast::RoutersAndCoordinator),
            0xFFFB => AddressKind::Broadcast(Broadcast::LowPowerRouters),
            0xFFF8..=0xFFFE => AddressKind::Broadcast(Broadcast::Reserved(self.0)),
            raw => AddressKind::Unicast(UnicastAddr(raw)),
        }
    }

    /// The address as a unicast address, if it is one.
    pub const fn unicast(self) -> Option<UnicastAddr> {
        match self.kind() {
            AddressKind::Unicast(addr) => Some(addr),
            AddressKind::Broadcast(_) => None,
        }
    }
}

/// A short address that names exactly one node, `0x0000..=0xFFF7`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnicastAddr(u16);

impl UnicastAddr {
    /// The coordinator.
    pub const COORDINATOR: UnicastAddr = UnicastAddr(0x0000);

    /// Parses a unicast address; broadcast values are rejected.
    pub const fn new(raw: u16) -> Result<Self, IdError> {
        if raw >= 0xFFF8 {
            Err(IdError::NotUnicast(raw))
        } else {
            Ok(UnicastAddr(raw))
        }
    }

    /// The raw wire value.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The same address as a [`ShortAddr`].
    pub const fn short(self) -> ShortAddr {
        ShortAddr(self.0)
    }
}

impl fmt::Display for UnicastAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#06x}", self.0)
    }
}

/// A 16-bit PAN identifier: never `0x0000` and never `0xFFFF` (the broadcast PAN).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PanId(u16);

impl PanId {
    /// Parses a PAN id.
    pub const fn new(raw: u16) -> Result<Self, IdError> {
        match raw {
            0x0000 | 0xFFFF => Err(IdError::ReservedPanId(raw)),
            _ => Ok(PanId(raw)),
        }
    }

    /// The raw value.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// A 64-bit extended PAN identifier, in display order; neither all zeros nor all ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtendedPanId([u8; 8]);

impl ExtendedPanId {
    /// Parses a big-endian (display order) extended PAN id.
    pub const fn new(bytes: [u8; 8]) -> Result<Self, IdError> {
        let value = u64::from_be_bytes(bytes);
        if value == 0 || value == u64::MAX {
            Err(IdError::ReservedExtendedPanId)
        } else {
            Ok(ExtendedPanId(bytes))
        }
    }

    /// Parses the wire (little-endian) form.
    pub fn from_le_bytes(mut bytes: [u8; 8]) -> Result<Self, IdError> {
        bytes.reverse();
        Self::new(bytes)
    }

    /// Display order.
    pub const fn to_be_bytes(self) -> [u8; 8] {
        self.0
    }

    /// Wire order.
    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut bytes = self.0;
        bytes.reverse();
        bytes
    }
}

/// A 2.4 GHz IEEE 802.15.4 channel usable by Zigbee: `11..=26`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RadioChannel(u8);

impl RadioChannel {
    /// The lowest 2.4 GHz channel.
    pub const MIN: RadioChannel = RadioChannel(11);
    /// The highest 2.4 GHz channel.
    pub const MAX: RadioChannel = RadioChannel(26);

    /// Parses a channel number.
    pub const fn new(raw: u8) -> Result<Self, IdError> {
        match raw {
            11..=26 => Ok(RadioChannel(raw)),
            _ => Err(IdError::ChannelOutOfRange(raw)),
        }
    }

    /// The channel number.
    pub const fn get(self) -> u8 {
        self.0
    }

    /// The channel's bit in a page-0 channel mask (`1 << channel`).
    pub const fn mask(self) -> u32 {
        // `self.0 <= 26`, so the shift never overflows.
        1u32.wrapping_shl(self.0 as u32)
    }
}

/// An endpoint on a node: `0` is the ZDO, `1..=240` are application endpoints.
///
/// Values above 240 (Green Power at 242, broadcast at 255, reserved) are not endpoints a
/// device application owns; [`crate::ezsp::ApsEndpoint`] keeps them apart on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointId(u8);

impl EndpointId {
    /// The Zigbee Device Object endpoint.
    pub const ZDO: EndpointId = EndpointId(0);

    /// Parses `0..=240`.
    pub const fn new(raw: u8) -> Result<Self, IdError> {
        if raw > 240 {
            Err(IdError::EndpointOutOfRange(raw))
        } else {
            Ok(EndpointId(raw))
        }
    }

    /// Parses an application endpoint, `1..=240`.
    pub const fn application(raw: u8) -> Result<Self, IdError> {
        match raw {
            0 => Err(IdError::NotApplicationEndpoint),
            1..=240 => Ok(EndpointId(raw)),
            _ => Err(IdError::EndpointOutOfRange(raw)),
        }
    }

    /// The raw endpoint number.
    pub const fn get(self) -> u8 {
        self.0
    }

    /// True for endpoint 0.
    pub const fn is_zdo(self) -> bool {
        self.0 == 0
    }
}

macro_rules! plain_id {
    ($(#[$doc:meta])* $name:ident($inner:ty)) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name($inner);

        impl $name {
            /// Wraps a raw value; every value is well formed.
            pub const fn new(raw: $inner) -> Self {
                $name(raw)
            }

            /// The raw value.
            pub const fn get(self) -> $inner {
                self.0
            }
        }
    };
}

plain_id!(
    /// A ZCL cluster identifier (or a ZDO cluster in the ZDO profile).
    ClusterId(u16)
);
plain_id!(
    /// A ZCL attribute identifier within a cluster.
    AttributeId(u16)
);
plain_id!(
    /// A ZCL command identifier, global or cluster specific.
    CommandId(u8)
);
plain_id!(
    /// An application profile identifier.
    ProfileId(u16)
);

impl ProfileId {
    /// The Zigbee Device Profile (ZDO), `0x0000`.
    pub const ZDO: ProfileId = ProfileId(0x0000);
    /// Home Automation, `0x0104`; Zigbee 3.0 devices use it for all ZCL traffic.
    pub const HOME_AUTOMATION: ProfileId = ProfileId(0x0104);
    /// Zigbee Light Link, `0xC05E`.
    pub const LIGHT_LINK: ProfileId = ProfileId(0xC05E);
}

/// How long the coordinator lets devices join: `0..=254` seconds.
///
/// `0` closes joining. `255` means "open forever" to the stack and is rejected here, so a
/// coordinator can never leave the network open by accident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PermitJoinSecs(u8);

impl PermitJoinSecs {
    /// Joining closed.
    pub const CLOSED: PermitJoinSecs = PermitJoinSecs(0);
    /// The longest time-boxed window.
    pub const MAX: PermitJoinSecs = PermitJoinSecs(254);

    /// Parses a duration; `255` is rejected.
    pub const fn new(secs: u8) -> Result<Self, IdError> {
        if secs == u8::MAX {
            Err(IdError::PermitJoinForever)
        } else {
            Ok(PermitJoinSecs(secs))
        }
    }

    /// Seconds.
    pub const fn get(self) -> u8 {
        self.0
    }

    /// True when this closes joining.
    pub const fn is_closed(self) -> bool {
        self.0 == 0
    }
}

impl TryFrom<u8> for PermitJoinSecs {
    type Error = IdError;

    fn try_from(secs: u8) -> Result<Self, IdError> {
        Self::new(secs)
    }
}

/// Radio transmit power in dBm, `-20..=20`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TxPower(i8);

impl TxPower {
    /// A conservative default.
    pub const DEFAULT: TxPower = TxPower(5);

    /// Parses a power level.
    pub const fn new(dbm: i8) -> Result<Self, IdError> {
        if dbm < -20 || dbm > 20 {
            Err(IdError::TxPowerOutOfRange(dbm))
        } else {
            Ok(TxPower(dbm))
        }
    }

    /// dBm.
    pub const fn get(self) -> i8 {
        self.0
    }
}

macro_rules! secret_key {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// `Debug` never prints the bytes, equality does not exit early, there is no `Clone`,
        /// and the bytes are overwritten with zeros when the value is dropped.
        pub struct $name([u8; 16]);

        impl $name {
            /// Parses a key; an all-zero key is an unset key and is rejected.
            pub fn new(bytes: [u8; 16]) -> Result<Self, IdError> {
                if bytes.iter().all(|b| *b == 0) {
                    Err(IdError::ZeroKey)
                } else {
                    Ok($name(bytes))
                }
            }

            /// The key bytes, for the one place that must put them on the wire.
            pub fn expose_secret(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                equal_in_constant_time(&self.0, &other.0)
            }
        }

        impl Eq for $name {}

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                for byte in self.0.iter_mut() {
                    *byte = 0;
                }
                core::hint::black_box(&mut self.0);
            }
        }
    };
}

secret_key!(
    /// The 128-bit Zigbee network key.
    NetworkKey
);
secret_key!(
    /// A 128-bit APS link key (trust-centre link key or install-code derived key).
    LinkKey
);

impl LinkKey {
    /// The publicly known Zigbee 3.0 default trust-centre link key, `ZigBeeAlliance09`.
    pub fn zigbee_alliance_09() -> LinkKey {
        LinkKey(*b"ZigBeeAlliance09")
    }
}
