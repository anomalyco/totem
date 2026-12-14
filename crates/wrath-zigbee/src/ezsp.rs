//! EZSP: the EmberZNet Serial Protocol from Silicon Labs UG100, protocol versions 8 to 14.
//!
//! An EZSP frame is `sequence | frame control | frame id | parameters`. Two formats exist:
//!
//! * **legacy**: one frame-control byte and a one-byte frame id. A host uses it for exactly one
//!   frame, the first `version` command, because it does not yet know what the NCP speaks.
//! * **extended** (v8 and later): a two-byte frame control (low byte as before; high byte
//!   carries the frame format version `0b01`, padding and security bits) and a two-byte,
//!   little-endian frame id.
//!
//! Parameter layouts that changed across versions are chosen by [`EzspVersion`]. From v14
//! (EmberZNet 8.x) status values are 32-bit `sl_status_t` instead of 8-bit `EmberStatus`,
//! `sendUnicast` and `messageSentHandler` carry a 16-bit message tag, and
//! `incomingMessageHandler` carries an `EmberRxPacketInfo` record with the sender's EUI-64.
//! [`Status`] normalizes both status spaces.

use crate::ids::{
    ClusterId, EndpointId, Eui64, ExtendedPanId, IdError, LinkKey, NetworkKey, PanId,
    PermitJoinSecs, ProfileId, RadioChannel, ShortAddr, TxPower, UnicastAddr,
};
use crate::wire::{put_u16_le, put_u32_le, Reader};

/// The longest EZSP frame.
pub const MAX_FRAME_LEN: usize = 220;

/// Why bytes are not a valid EZSP frame or parameter list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EzspError {
    /// The frame or a field ended early.
    #[error("{0} is truncated")]
    Truncated(&'static str),
    /// Bytes were left after the last parameter.
    #[error("{what} has {extra} trailing bytes")]
    TrailingBytes {
        /// What was being parsed.
        what: &'static str,
        /// How many bytes were left.
        extra: usize,
    },
    /// A frame longer than [`MAX_FRAME_LEN`].
    #[error("EZSP frame of {0} bytes exceeds {MAX_FRAME_LEN}")]
    FrameTooLong(usize),
    /// The extended frame-control high byte is not format version 1 with clear reserved bits.
    #[error("unsupported extended frame control high byte {0:#04x}")]
    FrameFormat(u8),
    /// The frame uses EZSP security, which this host does not enable.
    #[error("secured or padded EZSP frames are not supported")]
    SecuredFrame,
    /// A legacy frame for anything but `version`.
    #[error("frame id {0:#06x} cannot use the legacy format")]
    NotLegacy(u16),
    /// A protocol version outside 8..=14.
    #[error("EZSP protocol version {0} is outside 8..=14")]
    UnsupportedVersion(u8),
    /// A frame id this crate does not decode in that direction.
    #[error("frame id {0:#06x} is not decoded here")]
    UnknownFrameId(u16),
    /// A value that does not fit its field in this protocol version.
    #[error("{what} value {value:#x} does not fit")]
    BadValue {
        /// The field.
        what: &'static str,
        /// The value.
        value: u32,
    },
    /// A message payload longer than [`ApsPayload::MAX`].
    #[error("APS payload of {0} bytes is too long")]
    PayloadTooLong(usize),
    /// A list with more entries than allowed.
    #[error("{0} has too many entries")]
    TooMany(&'static str),
    /// An identifier failed to parse.
    #[error(transparent)]
    Id(#[from] IdError),
}

fn truncated(what: &'static str) -> impl Fn() -> EzspError {
    move || EzspError::Truncated(what)
}

fn finish(reader: Reader<'_>, what: &'static str) -> Result<(), EzspError> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err(EzspError::TrailingBytes {
            what,
            extra: reader.remaining(),
        })
    }
}

/// A negotiated EZSP protocol version, `8..=14`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EzspVersion(u8);

impl EzspVersion {
    /// The oldest version with the extended frame format.
    pub const MIN: EzspVersion = EzspVersion(8);
    /// The newest version this crate speaks.
    pub const MAX: EzspVersion = EzspVersion(14);

    /// Parses `8..=14`.
    pub const fn new(raw: u8) -> Result<Self, EzspError> {
        match raw {
            8..=14 => Ok(EzspVersion(raw)),
            _ => Err(EzspError::UnsupportedVersion(raw)),
        }
    }

    /// The version number.
    pub const fn get(self) -> u8 {
        self.0
    }

    /// True from v14, where statuses are 32-bit `sl_status_t` and the layouts described in
    /// the module documentation apply.
    pub const fn uses_sl_status(self) -> bool {
        self.0 >= 14
    }
}

/// A 16-bit EZSP frame identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FrameId(pub u16);

impl FrameId {
    /// `version`.
    pub const VERSION: FrameId = FrameId(0x0000);
    /// `addEndpoint`.
    pub const ADD_ENDPOINT: FrameId = FrameId(0x0002);
    /// `networkInit`.
    pub const NETWORK_INIT: FrameId = FrameId(0x0017);
    /// `stackStatusHandler` (callback).
    pub const STACK_STATUS_HANDLER: FrameId = FrameId(0x0019);
    /// `formNetwork`.
    pub const FORM_NETWORK: FrameId = FrameId(0x001E);
    /// `permitJoining`.
    pub const PERMIT_JOINING: FrameId = FrameId(0x0022);
    /// `trustCenterJoinHandler` (callback).
    pub const TRUST_CENTER_JOIN_HANDLER: FrameId = FrameId(0x0024);
    /// `sendUnicast`.
    pub const SEND_UNICAST: FrameId = FrameId(0x0034);
    /// `messageSentHandler` (callback).
    pub const MESSAGE_SENT_HANDLER: FrameId = FrameId(0x003F);
    /// `incomingMessageHandler` (callback).
    pub const INCOMING_MESSAGE_HANDLER: FrameId = FrameId(0x0045);
    /// `invalidCommand` (response to a command the NCP did not accept).
    pub const INVALID_COMMAND: FrameId = FrameId(0x0058);
    /// `setInitialSecurityState`.
    pub const SET_INITIAL_SECURITY_STATE: FrameId = FrameId(0x0068);
}

/// Which way a frame travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Host to NCP.
    Command,
    /// NCP to host: a response or a callback.
    Response,
}

/// Whether a response frame is a callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackKind {
    /// An ordinary response.
    None,
    /// A callback delivered in answer to the `callback` command.
    Synchronous,
    /// A callback the NCP sent on its own (normal over UART).
    Asynchronous,
}

/// The frame-control low byte, decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameControl {
    /// Command or response.
    pub direction: Direction,
    /// Network index, `0..=3`.
    pub network_index: u8,
    /// Commands only: the NCP sleep mode, `0..=3` (0 = idle).
    pub sleep_mode: u8,
    /// Responses only: callback type.
    pub callback: CallbackKind,
    /// Responses only: more callbacks are waiting.
    pub callback_pending: bool,
    /// Responses only: the NCP truncated the response.
    pub truncated: bool,
    /// Responses only: the NCP ran out of memory since the last response.
    pub overflow: bool,
}

impl FrameControl {
    /// A command on network 0 with the NCP left idle.
    pub const COMMAND: FrameControl = FrameControl {
        direction: Direction::Command,
        network_index: 0,
        sleep_mode: 0,
        callback: CallbackKind::None,
        callback_pending: false,
        truncated: false,
        overflow: false,
    };

    /// An ordinary response on network 0.
    pub const RESPONSE: FrameControl = FrameControl {
        direction: Direction::Response,
        ..Self::COMMAND
    };

    /// An asynchronous callback on network 0.
    pub const ASYNC_CALLBACK: FrameControl = FrameControl {
        callback: CallbackKind::Asynchronous,
        ..Self::RESPONSE
    };

    /// The low byte.
    pub fn to_byte(self) -> u8 {
        let index = (self.network_index & 0x03).wrapping_shl(5);
        match self.direction {
            Direction::Command => index | (self.sleep_mode & 0x03),
            Direction::Response => {
                let callback = match self.callback {
                    CallbackKind::None => 0,
                    CallbackKind::Synchronous => 0x08,
                    CallbackKind::Asynchronous => 0x10,
                };
                0x80 | index
                    | callback
                    | u8::from(self.callback_pending).wrapping_shl(2)
                    | u8::from(self.truncated).wrapping_shl(1)
                    | u8::from(self.overflow)
            }
        }
    }

    /// Decodes the low byte.
    pub fn from_byte(byte: u8) -> Self {
        let network_index = byte.wrapping_shr(5) & 0x03;
        if byte & 0x80 == 0 {
            FrameControl {
                network_index,
                sleep_mode: byte & 0x03,
                ..Self::COMMAND
            }
        } else {
            let callback = if byte & 0x10 != 0 {
                CallbackKind::Asynchronous
            } else if byte & 0x08 != 0 {
                CallbackKind::Synchronous
            } else {
                CallbackKind::None
            };
            FrameControl {
                direction: Direction::Response,
                network_index,
                sleep_mode: 0,
                callback,
                callback_pending: byte & 0x04 != 0,
                truncated: byte & 0x02 != 0,
                overflow: byte & 0x01 != 0,
            }
        }
    }
}

/// The two framings EZSP uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameFormat {
    /// One-byte frame control and frame id (only for the first `version`).
    Legacy,
    /// Two-byte frame control and frame id (v8 and later).
    Extended,
}

/// The extended frame-control high byte this host sends: format version 1, unsecured,
/// unpadded.
const EXTENDED_HIGH_BYTE: u8 = 0x01;

/// One EZSP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EzspFrame {
    /// Sequence number; a response echoes its command's.
    pub sequence: u8,
    /// Frame control low byte.
    pub control: FrameControl,
    /// Frame id.
    pub frame_id: FrameId,
    /// Parameter bytes.
    pub parameters: Vec<u8>,
}

impl EzspFrame {
    /// Encodes the frame.
    pub fn encode(&self, format: FrameFormat) -> Result<Vec<u8>, EzspError> {
        let mut out = vec![self.sequence, self.control.to_byte()];
        match format {
            FrameFormat::Legacy => {
                if self.frame_id != FrameId::VERSION {
                    return Err(EzspError::NotLegacy(self.frame_id.0));
                }
                out.push(0x00);
            }
            FrameFormat::Extended => {
                out.push(EXTENDED_HIGH_BYTE);
                put_u16_le(&mut out, self.frame_id.0);
            }
        }
        out.extend_from_slice(&self.parameters);
        if out.len() > MAX_FRAME_LEN {
            return Err(EzspError::FrameTooLong(out.len()));
        }
        Ok(out)
    }

    /// Decodes a frame in either format.
    ///
    /// The third byte tells them apart: in the extended format it is the high frame-control
    /// byte and always carries format version 1, so a zero there can only be the legacy
    /// `version` frame id.
    pub fn decode(bytes: &[u8]) -> Result<(EzspFrame, FrameFormat), EzspError> {
        if bytes.len() > MAX_FRAME_LEN {
            return Err(EzspError::FrameTooLong(bytes.len()));
        }
        let mut reader = Reader::new(bytes);
        let sequence = reader.u8().ok_or_else(truncated("EZSP frame"))?;
        let control = FrameControl::from_byte(reader.u8().ok_or_else(truncated("EZSP frame"))?);
        let third = reader.u8().ok_or_else(truncated("EZSP frame"))?;
        if third == 0x00 {
            let frame = EzspFrame {
                sequence,
                control,
                frame_id: FrameId::VERSION,
                parameters: reader.rest().to_vec(),
            };
            return Ok((frame, FrameFormat::Legacy));
        }
        if third & 0xC0 != 0 {
            return Err(EzspError::SecuredFrame);
        }
        if third != EXTENDED_HIGH_BYTE {
            return Err(EzspError::FrameFormat(third));
        }
        let frame_id = FrameId(reader.u16_le().ok_or_else(truncated("EZSP frame id"))?);
        let frame = EzspFrame {
            sequence,
            control,
            frame_id,
            parameters: reader.rest().to_vec(),
        };
        Ok((frame, FrameFormat::Extended))
    }
}

/// An EZSP status, normalized across 8-bit `EmberStatus` (v8..=13) and 32-bit `sl_status_t`
/// (v14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// Success (zero in both spaces).
    Success,
    /// The network is up.
    NetworkUp,
    /// The network went down.
    NetworkDown,
    /// The node has no network.
    NotJoined,
    /// Any other value, raw, in the version's own status space.
    Other(u32),
}

impl Status {
    const EMBER: [(Status, u32); 3] = [
        (Status::NetworkUp, 0x90),
        (Status::NetworkDown, 0x91),
        (Status::NotJoined, 0x93),
    ];
    const SL: [(Status, u32); 3] = [
        (Status::NetworkUp, 0x15),
        (Status::NetworkDown, 0x16),
        (Status::NotJoined, 0x17),
    ];

    fn table(version: EzspVersion) -> &'static [(Status, u32); 3] {
        if version.uses_sl_status() {
            &Self::SL
        } else {
            &Self::EMBER
        }
    }

    /// The raw value in `version`'s status space.
    pub fn raw(self, version: EzspVersion) -> u32 {
        match self {
            Status::Success => 0,
            Status::Other(raw) => raw,
            known => Self::table(version)
                .iter()
                .find(|(s, _)| *s == known)
                .map_or(0, |(_, raw)| *raw),
        }
    }

    /// Normalizes a raw value from `version`'s status space.
    pub fn from_raw(raw: u32, version: EzspVersion) -> Status {
        if raw == 0 {
            return Status::Success;
        }
        Self::table(version)
            .iter()
            .find(|(_, r)| *r == raw)
            .map_or(Status::Other(raw), |(s, _)| *s)
    }

    /// True for [`Status::Success`].
    pub fn is_success(self) -> bool {
        self == Status::Success
    }

    fn read(reader: &mut Reader<'_>, version: EzspVersion) -> Result<Status, EzspError> {
        let raw = if version.uses_sl_status() {
            reader.u32_le().ok_or_else(truncated("status"))?
        } else {
            u32::from(reader.u8().ok_or_else(truncated("status"))?)
        };
        Ok(Status::from_raw(raw, version))
    }

    fn write(self, out: &mut Vec<u8>, version: EzspVersion) -> Result<(), EzspError> {
        let raw = self.raw(version);
        if version.uses_sl_status() {
            put_u32_le(out, raw);
        } else {
            let byte = u8::try_from(raw).map_err(|_| EzspError::BadValue {
                what: "EmberStatus",
                value: raw,
            })?;
            out.push(byte);
        }
        Ok(())
    }
}

/// An APS endpoint byte, total over `u8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApsEndpoint {
    /// The ZDO (0) or an application endpoint (1..=240).
    Endpoint(EndpointId),
    /// The Green Power endpoint, 242.
    GreenPower,
    /// Every endpoint, 255.
    Broadcast,
    /// 241 and 243..=254.
    Reserved(u8),
}

impl ApsEndpoint {
    /// Classifies a raw endpoint byte.
    pub fn from_u8(raw: u8) -> Self {
        match raw {
            242 => ApsEndpoint::GreenPower,
            255 => ApsEndpoint::Broadcast,
            _ => EndpointId::new(raw).map_or(ApsEndpoint::Reserved(raw), ApsEndpoint::Endpoint),
        }
    }

    /// The raw byte.
    pub fn to_u8(self) -> u8 {
        match self {
            ApsEndpoint::Endpoint(id) => id.get(),
            ApsEndpoint::GreenPower => 242,
            ApsEndpoint::Broadcast => 255,
            ApsEndpoint::Reserved(raw) => raw,
        }
    }

    /// The endpoint, when it is the ZDO or an application endpoint.
    pub fn endpoint(self) -> Option<EndpointId> {
        match self {
            ApsEndpoint::Endpoint(id) => Some(id),
            _ => None,
        }
    }
}

/// `EmberApsOption` bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApsOptions(pub u16);

impl ApsOptions {
    /// APS-level retries with acknowledgement.
    pub const RETRY: u16 = 0x0040;
    /// Discover a route if none exists.
    pub const ENABLE_ROUTE_DISCOVERY: u16 = 0x0100;
    /// What this host uses for unicasts: retry plus route discovery.
    pub const UNICAST_DEFAULT: ApsOptions = ApsOptions(Self::RETRY | Self::ENABLE_ROUTE_DISCOVERY);
}

/// `EmberApsFrame`: APS addressing for one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApsFrame {
    /// Application profile.
    pub profile: ProfileId,
    /// Cluster.
    pub cluster: ClusterId,
    /// Sending endpoint.
    pub source: ApsEndpoint,
    /// Receiving endpoint.
    pub destination: ApsEndpoint,
    /// APS options.
    pub options: ApsOptions,
    /// Multicast group id (0 for unicast).
    pub group_id: u16,
    /// APS counter (set by the NCP on send).
    pub sequence: u8,
}

impl ApsFrame {
    fn read(reader: &mut Reader<'_>) -> Result<Self, EzspError> {
        let t = truncated("EmberApsFrame");
        Ok(ApsFrame {
            profile: ProfileId::new(reader.u16_le().ok_or_else(&t)?),
            cluster: ClusterId::new(reader.u16_le().ok_or_else(&t)?),
            source: ApsEndpoint::from_u8(reader.u8().ok_or_else(&t)?),
            destination: ApsEndpoint::from_u8(reader.u8().ok_or_else(&t)?),
            options: ApsOptions(reader.u16_le().ok_or_else(&t)?),
            group_id: reader.u16_le().ok_or_else(&t)?,
            sequence: reader.u8().ok_or_else(&t)?,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_u16_le(out, self.profile.get());
        put_u16_le(out, self.cluster.get());
        out.push(self.source.to_u8());
        out.push(self.destination.to_u8());
        put_u16_le(out, self.options.0);
        put_u16_le(out, self.group_id);
        out.push(self.sequence);
    }
}

/// An APS message body, at most [`ApsPayload::MAX`] bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ApsPayload(Vec<u8>);

impl ApsPayload {
    /// Kept well inside one EZSP frame. The radio's own unfragmented limit is enforced by the
    /// NCP, which answers `sendUnicast` with a "message too long" status.
    pub const MAX: usize = 128;

    /// Parses a payload length.
    pub fn new(bytes: Vec<u8>) -> Result<Self, EzspError> {
        if bytes.len() > Self::MAX {
            Err(EzspError::PayloadTooLong(bytes.len()))
        } else {
            Ok(ApsPayload(bytes))
        }
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, EzspError> {
        let len = reader.u8().ok_or_else(truncated("message length"))?;
        let bytes = reader
            .take(usize::from(len))
            .ok_or_else(truncated("message contents"))?;
        Self::new(bytes.to_vec())
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), EzspError> {
        let len =
            u8::try_from(self.0.len()).map_err(|_| EzspError::PayloadTooLong(self.0.len()))?;
        out.push(len);
        out.extend_from_slice(&self.0);
        Ok(())
    }
}

impl core::fmt::Debug for ApsPayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ApsPayload(")?;
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

/// A host-chosen tag echoed in `messageSentHandler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageTag(pub u8);

impl MessageTag {
    fn read(reader: &mut Reader<'_>, version: EzspVersion) -> Result<Self, EzspError> {
        if version.uses_sl_status() {
            let raw = reader.u16_le().ok_or_else(truncated("message tag"))?;
            u8::try_from(raw)
                .map(MessageTag)
                .map_err(|_| EzspError::BadValue {
                    what: "message tag",
                    value: u32::from(raw),
                })
        } else {
            Ok(MessageTag(
                reader.u8().ok_or_else(truncated("message tag"))?,
            ))
        }
    }

    fn write(self, out: &mut Vec<u8>, version: EzspVersion) {
        if version.uses_sl_status() {
            put_u16_le(out, u16::from(self.0));
        } else {
            out.push(self.0);
        }
    }
}

/// `addEndpoint` parameters: the coordinator's own application endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointDescriptor {
    /// Application endpoint (1..=240).
    pub endpoint: EndpointId,
    /// Profile.
    pub profile: ProfileId,
    /// Device id.
    pub device_id: u16,
    /// Device version.
    pub device_version: u8,
    /// Server clusters.
    pub input_clusters: Vec<ClusterId>,
    /// Client clusters.
    pub output_clusters: Vec<ClusterId>,
}

impl EndpointDescriptor {
    /// Cluster lists longer than this are refused.
    pub const MAX_CLUSTERS: usize = 32;
}

/// `EmberNetworkParameters` for `formNetwork`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkParameters {
    /// Extended PAN id.
    pub extended_pan_id: ExtendedPanId,
    /// PAN id.
    pub pan_id: PanId,
    /// Radio power.
    pub tx_power: TxPower,
    /// Channel.
    pub channel: RadioChannel,
    /// Network manager (the coordinator).
    pub nwk_manager: ShortAddr,
    /// Network update id.
    pub nwk_update_id: u8,
}

impl NetworkParameters {
    fn read(reader: &mut Reader<'_>) -> Result<Self, EzspError> {
        let t = truncated("EmberNetworkParameters");
        let extended_pan_id = ExtendedPanId::from_le_bytes(reader.array().ok_or_else(&t)?)?;
        let pan_id = PanId::new(reader.u16_le().ok_or_else(&t)?)?;
        let tx_power = TxPower::new(reader.i8().ok_or_else(&t)?)?;
        let channel = RadioChannel::new(reader.u8().ok_or_else(&t)?)?;
        let _join_method = reader.u8().ok_or_else(&t)?;
        let nwk_manager = ShortAddr::new(reader.u16_le().ok_or_else(&t)?);
        let nwk_update_id = reader.u8().ok_or_else(&t)?;
        let channels = reader.u32_le().ok_or_else(&t)?;
        if channels != channel.mask() {
            return Err(EzspError::BadValue {
                what: "channel mask",
                value: channels,
            });
        }
        Ok(NetworkParameters {
            extended_pan_id,
            pan_id,
            tx_power,
            channel,
            nwk_manager,
            nwk_update_id,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.extended_pan_id.to_le_bytes());
        put_u16_le(out, self.pan_id.get());
        out.extend_from_slice(&self.tx_power.get().to_le_bytes());
        out.push(self.channel.get());
        out.push(0x00); // EMBER_USE_MAC_ASSOCIATION
        put_u16_le(out, self.nwk_manager.get());
        out.push(self.nwk_update_id);
        put_u32_le(out, self.channel.mask());
    }
}

/// `EmberInitialSecurityState` for `setInitialSecurityState`.
///
/// Its `Debug` output never shows either key.
#[derive(Debug, PartialEq, Eq)]
pub struct InitialSecurityState {
    /// `EmberInitialSecurityBitmask`.
    pub bitmask: u16,
    /// The preconfigured trust-centre link key.
    pub preconfigured_key: LinkKey,
    /// The network key.
    pub network_key: NetworkKey,
    /// The network key sequence number.
    pub key_sequence: u8,
}

impl InitialSecurityState {
    /// Trust centre uses the global link key.
    pub const TRUST_CENTER_GLOBAL_LINK_KEY: u16 = 0x0004;
    /// Trust centre derives per-device keys by hashing.
    pub const TRUST_CENTER_USES_HASHED_LINK_KEY: u16 = 0x0084;
    /// `preconfigured_key` is set.
    pub const HAVE_PRECONFIGURED_KEY: u16 = 0x0100;
    /// `network_key` is set.
    pub const HAVE_NETWORK_KEY: u16 = 0x0200;
    /// Joining devices must use an encrypted key exchange.
    pub const REQUIRE_ENCRYPTED_KEY: u16 = 0x0800;

    /// A Zigbee 3.0 centralized trust centre with the given network key and the
    /// `ZigBeeAlliance09` global link key.
    pub fn coordinator(network_key: NetworkKey) -> Self {
        InitialSecurityState {
            bitmask: Self::TRUST_CENTER_GLOBAL_LINK_KEY
                | Self::TRUST_CENTER_USES_HASHED_LINK_KEY
                | Self::HAVE_PRECONFIGURED_KEY
                | Self::HAVE_NETWORK_KEY
                | Self::REQUIRE_ENCRYPTED_KEY,
            preconfigured_key: LinkKey::zigbee_alliance_09(),
            network_key,
            key_sequence: 0,
        }
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, EzspError> {
        let t = truncated("EmberInitialSecurityState");
        let bitmask = reader.u16_le().ok_or_else(&t)?;
        let preconfigured_key = LinkKey::new(reader.array().ok_or_else(&t)?)?;
        let network_key = NetworkKey::new(reader.array().ok_or_else(&t)?)?;
        let key_sequence = reader.u8().ok_or_else(&t)?;
        let _trust_center_eui64: [u8; 8] = reader.array().ok_or_else(&t)?;
        Ok(InitialSecurityState {
            bitmask,
            preconfigured_key,
            network_key,
            key_sequence,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_u16_le(out, self.bitmask);
        out.extend_from_slice(self.preconfigured_key.expose_secret());
        out.extend_from_slice(self.network_key.expose_secret());
        out.push(self.key_sequence);
        out.extend_from_slice(&[0u8; 8]); // no preconfigured trust-centre EUI-64
    }
}

/// `sendUnicast` parameters (direct addressing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendUnicast {
    /// The destination node.
    pub destination: UnicastAddr,
    /// APS addressing.
    pub aps: ApsFrame,
    /// Tag echoed in `messageSentHandler`.
    pub tag: MessageTag,
    /// Message body.
    pub payload: ApsPayload,
}

const OUTGOING_DIRECT: u8 = 0x00;

/// A host-to-NCP command this crate builds.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// `version(desiredProtocolVersion)`.
    Version {
        /// The version the host asks for.
        desired: u8,
    },
    /// `addEndpoint`.
    AddEndpoint(EndpointDescriptor),
    /// `networkInit(EmberNetworkInitStruct)`.
    NetworkInit {
        /// `EmberNetworkInitBitmask`.
        bitmask: u16,
    },
    /// `setInitialSecurityState`.
    SetInitialSecurityState(InitialSecurityState),
    /// `formNetwork`.
    FormNetwork(NetworkParameters),
    /// `permitJoining(duration)`.
    PermitJoining(PermitJoinSecs),
    /// `sendUnicast`.
    SendUnicast(SendUnicast),
}

impl Command {
    /// The frame id.
    pub fn frame_id(&self) -> FrameId {
        match self {
            Command::Version { .. } => FrameId::VERSION,
            Command::AddEndpoint(_) => FrameId::ADD_ENDPOINT,
            Command::NetworkInit { .. } => FrameId::NETWORK_INIT,
            Command::SetInitialSecurityState(_) => FrameId::SET_INITIAL_SECURITY_STATE,
            Command::FormNetwork(_) => FrameId::FORM_NETWORK,
            Command::PermitJoining(_) => FrameId::PERMIT_JOINING,
            Command::SendUnicast(_) => FrameId::SEND_UNICAST,
        }
    }

    /// The parameter bytes for `version`.
    pub fn encode_parameters(&self, version: EzspVersion) -> Result<Vec<u8>, EzspError> {
        let mut out = Vec::new();
        match self {
            Command::Version { desired } => out.push(*desired),
            Command::AddEndpoint(d) => {
                let inputs = u8::try_from(d.input_clusters.len())
                    .ok()
                    .filter(|n| usize::from(*n) <= EndpointDescriptor::MAX_CLUSTERS)
                    .ok_or(EzspError::TooMany("input cluster list"))?;
                let outputs = u8::try_from(d.output_clusters.len())
                    .ok()
                    .filter(|n| usize::from(*n) <= EndpointDescriptor::MAX_CLUSTERS)
                    .ok_or(EzspError::TooMany("output cluster list"))?;
                out.push(d.endpoint.get());
                put_u16_le(&mut out, d.profile.get());
                put_u16_le(&mut out, d.device_id);
                out.push(d.device_version);
                out.push(inputs);
                out.push(outputs);
                for cluster in d.input_clusters.iter().chain(d.output_clusters.iter()) {
                    put_u16_le(&mut out, cluster.get());
                }
            }
            Command::NetworkInit { bitmask } => put_u16_le(&mut out, *bitmask),
            Command::SetInitialSecurityState(state) => state.write(&mut out),
            Command::FormNetwork(params) => params.write(&mut out),
            Command::PermitJoining(secs) => out.push(secs.get()),
            Command::SendUnicast(send) => {
                out.push(OUTGOING_DIRECT);
                put_u16_le(&mut out, send.destination.get());
                send.aps.write(&mut out);
                send.tag.write(&mut out, version);
                send.payload.write(&mut out)?;
            }
        }
        Ok(out)
    }

    /// Decodes a command's parameters (the NCP side; used by simulators and tests).
    pub fn decode(
        frame_id: FrameId,
        parameters: &[u8],
        version: EzspVersion,
    ) -> Result<Command, EzspError> {
        let mut r = Reader::new(parameters);
        let command = match frame_id {
            FrameId::VERSION => Command::Version {
                desired: r.u8().ok_or_else(truncated("version"))?,
            },
            FrameId::ADD_ENDPOINT => {
                let t = truncated("addEndpoint");
                let endpoint = EndpointId::application(r.u8().ok_or_else(&t)?)?;
                let profile = ProfileId::new(r.u16_le().ok_or_else(&t)?);
                let device_id = r.u16_le().ok_or_else(&t)?;
                let device_version = r.u8().ok_or_else(&t)?;
                let inputs = usize::from(r.u8().ok_or_else(&t)?);
                let outputs = usize::from(r.u8().ok_or_else(&t)?);
                if inputs > EndpointDescriptor::MAX_CLUSTERS
                    || outputs > EndpointDescriptor::MAX_CLUSTERS
                {
                    return Err(EzspError::TooMany("cluster list"));
                }
                let mut read_list = |n: usize| -> Result<Vec<ClusterId>, EzspError> {
                    (0..n)
                        .map(|_| r.u16_le().map(ClusterId::new).ok_or_else(&t))
                        .collect()
                };
                let input_clusters = read_list(inputs)?;
                let output_clusters = read_list(outputs)?;
                Command::AddEndpoint(EndpointDescriptor {
                    endpoint,
                    profile,
                    device_id,
                    device_version,
                    input_clusters,
                    output_clusters,
                })
            }
            FrameId::NETWORK_INIT => Command::NetworkInit {
                bitmask: r.u16_le().ok_or_else(truncated("networkInit"))?,
            },
            FrameId::SET_INITIAL_SECURITY_STATE => {
                Command::SetInitialSecurityState(InitialSecurityState::read(&mut r)?)
            }
            FrameId::FORM_NETWORK => Command::FormNetwork(NetworkParameters::read(&mut r)?),
            FrameId::PERMIT_JOINING => Command::PermitJoining(PermitJoinSecs::new(
                r.u8().ok_or_else(truncated("permitJoining"))?,
            )?),
            FrameId::SEND_UNICAST => {
                let t = truncated("sendUnicast");
                let kind = r.u8().ok_or_else(&t)?;
                if kind != OUTGOING_DIRECT {
                    return Err(EzspError::BadValue {
                        what: "outgoing message type",
                        value: u32::from(kind),
                    });
                }
                let destination = UnicastAddr::new(r.u16_le().ok_or_else(&t)?)?;
                let aps = ApsFrame::read(&mut r)?;
                let tag = MessageTag::read(&mut r, version)?;
                let payload = ApsPayload::read(&mut r)?;
                Command::SendUnicast(SendUnicast {
                    destination,
                    aps,
                    tag,
                    payload,
                })
            }
            other => return Err(EzspError::UnknownFrameId(other.0)),
        };
        finish(r, "command parameters")?;
        Ok(command)
    }
}

/// `version` response parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionInfo {
    /// The NCP's EZSP protocol version.
    pub protocol_version: u8,
    /// Stack type (2 = mesh).
    pub stack_type: u8,
    /// EmberZNet version, nibble-coded.
    pub stack_version: u16,
}

impl VersionInfo {
    /// Decodes the response parameters.
    pub fn decode(parameters: &[u8]) -> Result<Self, EzspError> {
        let mut r = Reader::new(parameters);
        let t = truncated("version response");
        let info = VersionInfo {
            protocol_version: r.u8().ok_or_else(&t)?,
            stack_type: r.u8().ok_or_else(&t)?,
            stack_version: r.u16_le().ok_or_else(&t)?,
        };
        finish(r, "version response")?;
        Ok(info)
    }

    /// Encodes the response parameters.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.protocol_version, self.stack_type];
        put_u16_le(&mut out, self.stack_version);
        out
    }
}

/// A response to one of the commands in [`Command`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    /// `version`.
    Version(VersionInfo),
    /// A command whose only result is a status.
    Status(Status),
    /// `sendUnicast`.
    SendUnicast {
        /// Whether the NCP accepted the message.
        status: Status,
        /// The APS counter it assigned.
        aps_sequence: u8,
    },
    /// `invalidCommand`: the NCP rejected the command; carries an `EzspStatus`.
    InvalidCommand(u8),
}

impl Response {
    /// Decodes a response to a command with `frame_id`.
    pub fn decode(
        frame_id: FrameId,
        parameters: &[u8],
        version: EzspVersion,
    ) -> Result<Response, EzspError> {
        let mut r = Reader::new(parameters);
        let response = match frame_id {
            FrameId::VERSION => return VersionInfo::decode(parameters).map(Response::Version),
            FrameId::INVALID_COMMAND => {
                Response::InvalidCommand(r.u8().ok_or_else(truncated("invalidCommand"))?)
            }
            FrameId::ADD_ENDPOINT
            | FrameId::NETWORK_INIT
            | FrameId::SET_INITIAL_SECURITY_STATE
            | FrameId::FORM_NETWORK
            | FrameId::PERMIT_JOINING => Response::Status(Status::read(&mut r, version)?),
            FrameId::SEND_UNICAST => Response::SendUnicast {
                status: Status::read(&mut r, version)?,
                aps_sequence: r.u8().ok_or_else(truncated("sendUnicast response"))?,
            },
            other => return Err(EzspError::UnknownFrameId(other.0)),
        };
        finish(r, "response parameters")?;
        Ok(response)
    }

    /// Encodes response parameters (the NCP side).
    pub fn encode(&self, version: EzspVersion) -> Result<Vec<u8>, EzspError> {
        let mut out = Vec::new();
        match self {
            Response::Version(info) => out = info.encode(),
            Response::Status(status) => status.write(&mut out, version)?,
            Response::SendUnicast {
                status,
                aps_sequence,
            } => {
                status.write(&mut out, version)?;
                out.push(*aps_sequence);
            }
            Response::InvalidCommand(reason) => out.push(*reason),
        }
        Ok(out)
    }
}

/// `EmberDeviceUpdate` in `trustCenterJoinHandler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceUpdate {
    /// Secured rejoin.
    SecuredRejoin,
    /// Unsecured join (a new device).
    UnsecuredJoin,
    /// The device left.
    DeviceLeft,
    /// Unsecured rejoin.
    UnsecuredRejoin,
    /// Any other value.
    Other(u8),
}

impl DeviceUpdate {
    fn from_u8(raw: u8) -> Self {
        match raw {
            0 => DeviceUpdate::SecuredRejoin,
            1 => DeviceUpdate::UnsecuredJoin,
            2 => DeviceUpdate::DeviceLeft,
            3 => DeviceUpdate::UnsecuredRejoin,
            other => DeviceUpdate::Other(other),
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            DeviceUpdate::SecuredRejoin => 0,
            DeviceUpdate::UnsecuredJoin => 1,
            DeviceUpdate::DeviceLeft => 2,
            DeviceUpdate::UnsecuredRejoin => 3,
            DeviceUpdate::Other(raw) => raw,
        }
    }
}

/// `EmberJoinDecision` in `trustCenterJoinHandler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinDecision {
    /// Admitted with the preconfigured key.
    UsePreconfiguredKey,
    /// Admitted; network key sent in the clear.
    SendKeyInTheClear,
    /// Refused.
    Deny,
    /// No action.
    NoAction,
    /// Any other value.
    Other(u8),
}

impl JoinDecision {
    fn from_u8(raw: u8) -> Self {
        match raw {
            0 => JoinDecision::UsePreconfiguredKey,
            1 => JoinDecision::SendKeyInTheClear,
            2 => JoinDecision::Deny,
            3 => JoinDecision::NoAction,
            other => JoinDecision::Other(other),
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            JoinDecision::UsePreconfiguredKey => 0,
            JoinDecision::SendKeyInTheClear => 1,
            JoinDecision::Deny => 2,
            JoinDecision::NoAction => 3,
            JoinDecision::Other(raw) => raw,
        }
    }
}

/// `trustCenterJoinHandler` parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustCenterJoin {
    /// The device's short address.
    pub node: UnicastAddr,
    /// The device's IEEE address.
    pub eui64: Eui64,
    /// What happened.
    pub update: DeviceUpdate,
    /// What the trust centre decided.
    pub decision: JoinDecision,
    /// The parent the device joined through.
    pub parent: ShortAddr,
}

/// `EmberIncomingMessageType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingMessageType {
    /// Unicast.
    Unicast,
    /// Unicast reply.
    UnicastReply,
    /// Multicast.
    Multicast,
    /// Multicast sent by this node.
    MulticastLoopback,
    /// Broadcast.
    Broadcast,
    /// Broadcast sent by this node.
    BroadcastLoopback,
    /// Any other value.
    Other(u8),
}

impl IncomingMessageType {
    fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Unicast,
            1 => Self::UnicastReply,
            2 => Self::Multicast,
            3 => Self::MulticastLoopback,
            4 => Self::Broadcast,
            5 => Self::BroadcastLoopback,
            other => Self::Other(other),
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Self::Unicast => 0,
            Self::UnicastReply => 1,
            Self::Multicast => 2,
            Self::MulticastLoopback => 3,
            Self::Broadcast => 4,
            Self::BroadcastLoopback => 5,
            Self::Other(raw) => raw,
        }
    }
}

/// `incomingMessageHandler` parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingMessage {
    /// How it was addressed.
    pub kind: IncomingMessageType,
    /// APS addressing.
    pub aps: ApsFrame,
    /// Link quality of the last hop.
    pub last_hop_lqi: u8,
    /// RSSI of the last hop, dBm.
    pub last_hop_rssi: i8,
    /// The sender.
    pub sender: UnicastAddr,
    /// The sender's EUI-64 when the NCP knows it (v14 only).
    pub sender_eui64: Option<Eui64>,
    /// The APS payload (a ZDO or ZCL frame).
    pub payload: ApsPayload,
}

/// `messageSentHandler` parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageSent {
    /// Delivery result.
    pub status: Status,
    /// Destination (or binding/address-table index).
    pub destination: u16,
    /// APS addressing.
    pub aps: ApsFrame,
    /// The host's tag.
    pub tag: MessageTag,
}

/// An NCP-initiated callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Callback {
    /// `stackStatusHandler`.
    StackStatus(Status),
    /// `trustCenterJoinHandler`.
    TrustCenterJoin(TrustCenterJoin),
    /// `incomingMessageHandler`.
    IncomingMessage(IncomingMessage),
    /// `messageSentHandler`.
    MessageSent(MessageSent),
}

impl Callback {
    /// The frame id.
    pub fn frame_id(&self) -> FrameId {
        match self {
            Callback::StackStatus(_) => FrameId::STACK_STATUS_HANDLER,
            Callback::TrustCenterJoin(_) => FrameId::TRUST_CENTER_JOIN_HANDLER,
            Callback::IncomingMessage(_) => FrameId::INCOMING_MESSAGE_HANDLER,
            Callback::MessageSent(_) => FrameId::MESSAGE_SENT_HANDLER,
        }
    }

    /// True for frame ids decoded as callbacks.
    pub fn is_callback_id(frame_id: FrameId) -> bool {
        matches!(
            frame_id,
            FrameId::STACK_STATUS_HANDLER
                | FrameId::TRUST_CENTER_JOIN_HANDLER
                | FrameId::INCOMING_MESSAGE_HANDLER
                | FrameId::MESSAGE_SENT_HANDLER
        )
    }

    /// Decodes callback parameters.
    pub fn decode(
        frame_id: FrameId,
        parameters: &[u8],
        version: EzspVersion,
    ) -> Result<Callback, EzspError> {
        let mut r = Reader::new(parameters);
        let callback = match frame_id {
            FrameId::STACK_STATUS_HANDLER => Callback::StackStatus(Status::read(&mut r, version)?),
            FrameId::TRUST_CENTER_JOIN_HANDLER => {
                let t = truncated("trustCenterJoinHandler");
                let node = UnicastAddr::new(r.u16_le().ok_or_else(&t)?)?;
                let eui64 = Eui64::from_le_bytes(r.array().ok_or_else(&t)?)?;
                let update = DeviceUpdate::from_u8(r.u8().ok_or_else(&t)?);
                let decision = JoinDecision::from_u8(r.u8().ok_or_else(&t)?);
                let parent = ShortAddr::new(r.u16_le().ok_or_else(&t)?);
                Callback::TrustCenterJoin(TrustCenterJoin {
                    node,
                    eui64,
                    update,
                    decision,
                    parent,
                })
            }
            FrameId::INCOMING_MESSAGE_HANDLER => {
                let t = truncated("incomingMessageHandler");
                let kind = IncomingMessageType::from_u8(r.u8().ok_or_else(&t)?);
                let aps = ApsFrame::read(&mut r)?;
                let (lqi, rssi, sender, eui64) = if version.uses_sl_status() {
                    let sender = r.u16_le().ok_or_else(&t)?;
                    let eui: [u8; 8] = r.array().ok_or_else(&t)?;
                    let _binding_index = r.u8().ok_or_else(&t)?;
                    let _address_index = r.u8().ok_or_else(&t)?;
                    let lqi = r.u8().ok_or_else(&t)?;
                    let rssi = r.i8().ok_or_else(&t)?;
                    let _timestamp = r.u32_le().ok_or_else(&t)?;
                    (lqi, rssi, sender, Eui64::from_le_bytes(eui).ok())
                } else {
                    let lqi = r.u8().ok_or_else(&t)?;
                    let rssi = r.i8().ok_or_else(&t)?;
                    let sender = r.u16_le().ok_or_else(&t)?;
                    let _binding_index = r.u8().ok_or_else(&t)?;
                    let _address_index = r.u8().ok_or_else(&t)?;
                    (lqi, rssi, sender, None)
                };
                let payload = ApsPayload::read(&mut r)?;
                Callback::IncomingMessage(IncomingMessage {
                    kind,
                    aps,
                    last_hop_lqi: lqi,
                    last_hop_rssi: rssi,
                    sender: UnicastAddr::new(sender)?,
                    sender_eui64: eui64,
                    payload,
                })
            }
            FrameId::MESSAGE_SENT_HANDLER => {
                let t = truncated("messageSentHandler");
                let sent = if version.uses_sl_status() {
                    let status = Status::read(&mut r, version)?;
                    let _kind = r.u8().ok_or_else(&t)?;
                    let destination = r.u16_le().ok_or_else(&t)?;
                    let aps = ApsFrame::read(&mut r)?;
                    let tag = MessageTag::read(&mut r, version)?;
                    MessageSent {
                        status,
                        destination,
                        aps,
                        tag,
                    }
                } else {
                    let _kind = r.u8().ok_or_else(&t)?;
                    let destination = r.u16_le().ok_or_else(&t)?;
                    let aps = ApsFrame::read(&mut r)?;
                    let tag = MessageTag::read(&mut r, version)?;
                    let status = Status::read(&mut r, version)?;
                    MessageSent {
                        status,
                        destination,
                        aps,
                        tag,
                    }
                };
                // The message contents may follow, depending on an NCP policy; they are not used.
                return Ok(Callback::MessageSent(sent));
            }
            other => return Err(EzspError::UnknownFrameId(other.0)),
        };
        finish(r, "callback parameters")?;
        Ok(callback)
    }

    /// Encodes callback parameters (the NCP side).
    pub fn encode(&self, version: EzspVersion) -> Result<Vec<u8>, EzspError> {
        let mut out = Vec::new();
        match self {
            Callback::StackStatus(status) => status.write(&mut out, version)?,
            Callback::TrustCenterJoin(join) => {
                put_u16_le(&mut out, join.node.get());
                out.extend_from_slice(&join.eui64.to_le_bytes());
                out.push(join.update.to_u8());
                out.push(join.decision.to_u8());
                put_u16_le(&mut out, join.parent.get());
            }
            Callback::IncomingMessage(msg) => {
                out.push(msg.kind.to_u8());
                msg.aps.write(&mut out);
                if version.uses_sl_status() {
                    put_u16_le(&mut out, msg.sender.get());
                    out.extend_from_slice(&msg.sender_eui64.map_or([0u8; 8], Eui64::to_le_bytes));
                    out.extend_from_slice(&[0xFF, 0xFF]);
                    out.push(msg.last_hop_lqi);
                    out.extend_from_slice(&msg.last_hop_rssi.to_le_bytes());
                    put_u32_le(&mut out, 0);
                } else {
                    out.push(msg.last_hop_lqi);
                    out.extend_from_slice(&msg.last_hop_rssi.to_le_bytes());
                    put_u16_le(&mut out, msg.sender.get());
                    out.extend_from_slice(&[0xFF, 0xFF]);
                }
                msg.payload.write(&mut out)?;
            }
            Callback::MessageSent(sent) => {
                if version.uses_sl_status() {
                    sent.status.write(&mut out, version)?;
                    out.push(OUTGOING_DIRECT);
                    put_u16_le(&mut out, sent.destination);
                    sent.aps.write(&mut out);
                    sent.tag.write(&mut out, version);
                } else {
                    out.push(OUTGOING_DIRECT);
                    put_u16_le(&mut out, sent.destination);
                    sent.aps.write(&mut out);
                    sent.tag.write(&mut out, version);
                    sent.status.write(&mut out, version)?;
                }
                out.push(0); // no message contents
            }
        }
        Ok(out)
    }
}
