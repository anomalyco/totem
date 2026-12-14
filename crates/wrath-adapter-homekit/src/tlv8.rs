//! Clean-room HAP TLV8 (Type-Length-Value, 8-bit tag & 8-bit length) codec.
//!
//! Implements HAP Specification (Non-Commercial Version, Release R2) Section 12.1:
//! - Values longer than 255 bytes are fragmented across consecutive items with the same tag.
//! - Consecutive fragments with the same non-separator tag are reassembled on decode.
//! - `0xFF` (`Separator`, zero length) delimits repeated records in lists such as `/pairings`.
//!
//! The [`camera`] submodule adds the TLV8 payloads of the `Camera RTP Stream Management`
//! service (`110`): supported video / audio / RTP configuration, the selected stream
//! configuration, `Setup Endpoints` and `Streaming Status`.

use thiserror::Error;

/// Maximum payload length per single TLV8 wire fragment.
pub const MAX_FRAGMENT_LEN: usize = 255;

/// HAP Pairing TLV8 tag values (HAP R2 Table 4-6).
pub struct TlvTag;

impl TlvTag {
    pub const METHOD: u8 = 0x00;
    pub const IDENTIFIER: u8 = 0x01;
    pub const SALT: u8 = 0x02;
    pub const PUBLIC_KEY: u8 = 0x03;
    pub const PROOF: u8 = 0x04;
    pub const ENCRYPTED_DATA: u8 = 0x05;
    pub const STATE: u8 = 0x06;
    pub const ERROR: u8 = 0x07;
    pub const RETRY_DELAY: u8 = 0x08;
    pub const CERTIFICATE: u8 = 0x09;
    pub const SIGNATURE: u8 = 0x0A;
    pub const PERMISSIONS: u8 = 0x0B;
    pub const FRAGMENT_DATA: u8 = 0x0C;
    pub const FRAGMENT_LAST: u8 = 0x0D;
    pub const FLAGS: u8 = 0x13;
    pub const SEPARATOR: u8 = 0xFF;
}

/// HAP Pairing method values (HAP R2 Table 4-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PairingMethod {
    PairSetup = 0x00,
    PairSetupWithAuth = 0x01,
    PairVerify = 0x02,
    AddPairing = 0x03,
    RemovePairing = 0x04,
    ListPairings = 0x05,
}

impl TryFrom<u8> for PairingMethod {
    type Error = TlvError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::PairSetup),
            0x01 => Ok(Self::PairSetupWithAuth),
            0x02 => Ok(Self::PairVerify),
            0x03 => Ok(Self::AddPairing),
            0x04 => Ok(Self::RemovePairing),
            0x05 => Ok(Self::ListPairings),
            other => Err(TlvError::InvalidValue {
                tag: TlvTag::METHOD,
                detail: format!("unknown pairing method 0x{other:02x}"),
            }),
        }
    }
}

/// HAP Pairing error codes (HAP R2 Table 4-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TlvErrorCode {
    Unknown = 0x01,
    Authentication = 0x02,
    Backoff = 0x03,
    MaxPeers = 0x04,
    MaxTries = 0x05,
    Unavailable = 0x06,
    Busy = 0x07,
}

impl TryFrom<u8> for TlvErrorCode {
    type Error = TlvError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Unknown),
            0x02 => Ok(Self::Authentication),
            0x03 => Ok(Self::Backoff),
            0x04 => Ok(Self::MaxPeers),
            0x05 => Ok(Self::MaxTries),
            0x06 => Ok(Self::Unavailable),
            0x07 => Ok(Self::Busy),
            other => Err(TlvError::InvalidValue {
                tag: TlvTag::ERROR,
                detail: format!("unknown TLV error code 0x{other:02x}"),
            }),
        }
    }
}

/// HAP Controller permission levels (HAP R2 Table 4-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum PairingPermissions {
    RegularUser = 0x00,
    Admin = 0x01,
}

impl PairingPermissions {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

impl TryFrom<u8> for PairingPermissions {
    type Error = TlvError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::RegularUser),
            0x01 => Ok(Self::Admin),
            other => Err(TlvError::InvalidValue {
                tag: TlvTag::PERMISSIONS,
                detail: format!("unknown permissions 0x{other:02x}"),
            }),
        }
    }
}

/// Errors produced while decoding or validating TLV8 payloads.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TlvError {
    #[error("truncated TLV8 frame at byte offset {offset}")]
    Truncated { offset: usize },

    #[error("TLV8 separator tag (0xFF) must have length 0, got {len}")]
    NonEmptySeparator { len: usize },

    #[error("missing required TLV8 tag 0x{tag:02x}")]
    MissingTag { tag: u8 },

    #[error("invalid TLV8 value for tag 0x{tag:02x}: {detail}")]
    InvalidValue { tag: u8, detail: String },
}

/// A single logical TLV8 item (already reassembled across >255-byte fragments).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlvItem {
    pub tag: u8,
    pub value: Vec<u8>,
}

impl TlvItem {
    pub fn new(tag: u8, value: impl Into<Vec<u8>>) -> Self {
        Self {
            tag,
            value: value.into(),
        }
    }

    pub fn u8(tag: u8, value: u8) -> Self {
        Self {
            tag,
            value: vec![value],
        }
    }

    pub fn separator() -> Self {
        Self {
            tag: TlvTag::SEPARATOR,
            value: Vec::new(),
        }
    }
}

/// Collection of logical TLV8 items with lookup and fragmentation-aware codec helpers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlvList(pub Vec<TlvItem>);

impl TlvList {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn push(&mut self, tag: u8, value: impl Into<Vec<u8>>) -> &mut Self {
        self.0.push(TlvItem::new(tag, value));
        self
    }

    pub fn push_u8(&mut self, tag: u8, value: u8) -> &mut Self {
        self.0.push(TlvItem::u8(tag, value));
        self
    }

    pub fn push_separator(&mut self) -> &mut Self {
        self.0.push(TlvItem::separator());
        self
    }

    pub fn items(&self) -> &[TlvItem] {
        &self.0
    }

    pub fn get(&self, tag: u8) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|item| item.tag == tag)
            .map(|item| item.value.as_slice())
    }

    pub fn require(&self, tag: u8) -> Result<&[u8], TlvError> {
        self.get(tag).ok_or(TlvError::MissingTag { tag })
    }

    pub fn get_u8(&self, tag: u8) -> Result<Option<u8>, TlvError> {
        let Some(bytes) = self.get(tag) else {
            return Ok(None);
        };
        if bytes.len() != 1 {
            return Err(TlvError::InvalidValue {
                tag,
                detail: format!("expected 1 byte, got {}", bytes.len()),
            });
        }
        Ok(Some(bytes[0]))
    }

    pub fn require_u8(&self, tag: u8) -> Result<u8, TlvError> {
        self.get_u8(tag)?.ok_or(TlvError::MissingTag { tag })
    }

    /// Encodes all items into HAP TLV8 wire bytes, automatically fragmenting
    /// values larger than 255 bytes into consecutive chunks with the same tag.
    pub fn encode(&self) -> Vec<u8> {
        encode(&self.0)
    }

    /// Decodes HAP TLV8 wire bytes, reassembling consecutive same-tag fragments.
    pub fn decode(bytes: &[u8]) -> Result<Self, TlvError> {
        Ok(Self(decode(bytes)?))
    }

    /// Splits a TLV list into sub-lists delimited by `TlvTag::SEPARATOR` (`0xFF`).
    pub fn split_by_separator(&self) -> Vec<TlvList> {
        let mut groups = Vec::new();
        let mut current = Vec::new();
        for item in &self.0 {
            if item.tag == TlvTag::SEPARATOR {
                if !current.is_empty() {
                    groups.push(TlvList(std::mem::take(&mut current)));
                }
            } else {
                current.push(item.clone());
            }
        }
        if !current.is_empty() {
            groups.push(TlvList(current));
        }
        groups
    }
}

/// Encodes a slice of `TlvItem`s into HAP TLV8 wire format.
///
/// Any item whose value exceeds 255 bytes is split into consecutive fragments
/// of up to 255 bytes carrying the same tag, per HAP R2 Section 12.1.1.
pub fn encode(items: &[TlvItem]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev_tag: Option<u8> = None;

    for item in items {
        if item.tag == TlvTag::SEPARATOR {
            out.push(TlvTag::SEPARATOR);
            out.push(0);
            prev_tag = Some(TlvTag::SEPARATOR);
            continue;
        }

        // Two distinct consecutive items with the same tag must be separated by 0xFF
        // so the decoder does not coalesce them as fragments of one value.
        if prev_tag == Some(item.tag) {
            out.push(TlvTag::SEPARATOR);
            out.push(0);
        }

        if item.value.is_empty() {
            out.push(item.tag);
            out.push(0);
        } else {
            for chunk in item.value.chunks(MAX_FRAGMENT_LEN) {
                out.push(item.tag);
                out.push(chunk.len() as u8);
                out.extend_from_slice(chunk);
            }
        }
        prev_tag = Some(item.tag);
    }

    out
}

/// Decodes HAP TLV8 wire bytes into logical `TlvItem`s, reassembling
/// consecutive fragments with identical non-separator tags.
pub fn decode(bytes: &[u8]) -> Result<Vec<TlvItem>, TlvError> {
    let mut out: Vec<TlvItem> = Vec::new();
    let mut offset = 0usize;

    while offset < bytes.len() {
        if offset + 2 > bytes.len() {
            return Err(TlvError::Truncated { offset });
        }
        let tag = bytes[offset];
        let len = bytes[offset + 1] as usize;
        offset += 2;

        if offset + len > bytes.len() {
            return Err(TlvError::Truncated { offset: offset - 2 });
        }
        let slice = &bytes[offset..offset + len];
        offset += len;

        if tag == TlvTag::SEPARATOR {
            if len != 0 {
                return Err(TlvError::NonEmptySeparator { len });
            }
            out.push(TlvItem::separator());
            continue;
        }

        if let Some(last) = out.last_mut() {
            if last.tag == tag {
                last.value.extend_from_slice(slice);
                continue;
            }
        }

        out.push(TlvItem::new(tag, slice.to_vec()));
    }

    Ok(out)
}

/// Clean-room TLV8 payloads of the HAP `Camera RTP Stream Management` service (`110`).
///
/// Every structure here is a pure codec: `encode` produces the exact wire bytes a HAP
/// characteristic carries (Base64-wrapped by the caller) and `decode` is total — anything
/// that is not a well-formed payload returns `None` instead of guessing.
///
/// Tag numbers were taken from the HAP specification's camera chapters and cross-checked
/// against the public TLV table published with HAP-NodeJS
/// (<https://github.com/homebridge/HAP-NodeJS/blob/latest/src/lib/camera/RTPStreamManagement.ts>).
/// Numeric payloads are little-endian, as everywhere else in HAP TLV8.
pub mod camera {
    use super::{decode, TlvList, TlvTag};

    // --- Streaming Status (120) -------------------------------------------------
    /// `Streaming Status` item tag.
    pub const STREAMING_STATUS_STATUS: u8 = 0x01;
    /// Stream is available for a new session.
    pub const STREAMING_AVAILABLE: u8 = 0x00;
    /// A session already holds the stream.
    pub const STREAMING_IN_USE: u8 = 0x01;
    /// The stream is unavailable for another reason.
    pub const STREAMING_UNAVAILABLE: u8 = 0x02;

    // --- Supported Video Stream Configuration (114) -----------------------------
    /// Outer item: one video codec configuration.
    pub const VIDEO_CODEC_CONFIGURATION: u8 = 0x01;
    /// Inner item: codec type.
    pub const VIDEO_CODEC_TYPE: u8 = 0x01;
    /// Inner item: codec parameters.
    pub const VIDEO_CODEC_PARAMETERS: u8 = 0x02;
    /// Inner item: one resolution / frame-rate triple (repeated).
    pub const VIDEO_ATTRIBUTES: u8 = 0x03;

    /// Codec parameter: H.264 profile id (repeated).
    pub const VIDEO_PROFILE_ID: u8 = 0x01;
    /// Codec parameter: H.264 level (repeated).
    pub const VIDEO_LEVEL: u8 = 0x02;
    /// Codec parameter: packetization mode.
    pub const VIDEO_PACKETIZATION_MODE: u8 = 0x03;
    /// Codec parameter: coordination-of-video-orientation support.
    pub const VIDEO_CVO_ENABLED: u8 = 0x04;
    /// Codec parameter: coordination-of-video-orientation RTP extension id.
    pub const VIDEO_CVO_ID: u8 = 0x05;

    /// Attribute: image width in pixels (`u16`).
    pub const IMAGE_WIDTH: u8 = 0x01;
    /// Attribute: image height in pixels (`u16`).
    pub const IMAGE_HEIGHT: u8 = 0x02;
    /// Attribute: frame rate in frames per second (`u8`).
    pub const FRAME_RATE: u8 = 0x03;

    /// The only video codec HAP currently defines.
    pub const VIDEO_CODEC_H264: u8 = 0x00;
    /// Non-interleaved packetization mode.
    pub const PACKETIZATION_MODE_NON_INTERLEAVED: u8 = 0x00;

    // --- Supported Audio Stream Configuration (115) -----------------------------
    /// Outer item: one audio codec configuration.
    pub const AUDIO_CODEC_CONFIGURATION: u8 = 0x01;
    /// Outer item: comfort-noise support.
    pub const AUDIO_COMFORT_NOISE_SUPPORT: u8 = 0x02;
    /// Inner item: codec type.
    pub const AUDIO_CODEC_TYPE: u8 = 0x01;
    /// Inner item: codec parameters.
    pub const AUDIO_CODEC_PARAMETERS: u8 = 0x02;
    /// Codec parameter: channel count.
    pub const AUDIO_CHANNEL: u8 = 0x01;
    /// Codec parameter: bit rate mode.
    pub const AUDIO_BIT_RATE: u8 = 0x02;
    /// Codec parameter: sample rate in kHz.
    pub const AUDIO_SAMPLE_RATE: u8 = 0x03;
    /// Codec parameter: packet time in ms (selected configuration only).
    pub const AUDIO_PACKET_TIME: u8 = 0x04;

    /// Audio codec: AAC-ELD.
    pub const AUDIO_CODEC_AAC_ELD: u8 = 0x02;
    /// Audio codec: Opus.
    pub const AUDIO_CODEC_OPUS: u8 = 0x03;

    // --- Supported RTP Configuration (116) --------------------------------------
    /// Item: the SRTP crypto suite this accessory supports.
    pub const SUPPORTED_SRTP_CRYPTO_SUITE: u8 = 0x02;
    /// `AES_CM_128_HMAC_SHA1_80`.
    pub const SRTP_AES_CM_128_HMAC_SHA1_80: u8 = 0x00;

    // --- Selected RTP Stream Configuration (117) --------------------------------
    /// Item: session control.
    pub const SELECTED_SESSION_CONTROL: u8 = 0x01;
    /// Item: selected video parameters.
    pub const SELECTED_VIDEO_PARAMETERS: u8 = 0x02;
    /// Item: selected audio parameters.
    pub const SELECTED_AUDIO_PARAMETERS: u8 = 0x03;

    /// Session control: 16-byte session identifier.
    pub const SESSION_IDENTIFIER: u8 = 0x01;
    /// Session control: command.
    pub const SESSION_COMMAND: u8 = 0x02;
    /// Session command: end the session.
    pub const SESSION_END: u8 = 0x00;
    /// Session command: start the session.
    pub const SESSION_START: u8 = 0x01;
    /// Session command: suspend the session.
    pub const SESSION_SUSPEND: u8 = 0x02;
    /// Session command: resume the session.
    pub const SESSION_RESUME: u8 = 0x03;
    /// Session command: reconfigure the session.
    pub const SESSION_RECONFIGURE: u8 = 0x04;

    /// Selected video parameter: RTP parameters.
    pub const SELECTED_VIDEO_RTP_PARAMETERS: u8 = 0x04;
    /// Selected audio parameter: RTP parameters.
    pub const SELECTED_AUDIO_RTP_PARAMETERS: u8 = 0x03;
    /// Selected audio parameter: comfort noise.
    pub const SELECTED_AUDIO_COMFORT_NOISE: u8 = 0x04;

    /// RTP parameter: payload type.
    pub const RTP_PAYLOAD_TYPE: u8 = 0x01;
    /// RTP parameter: synchronization source.
    pub const RTP_SYNCHRONIZATION_SOURCE: u8 = 0x02;
    /// RTP parameter: maximum bit rate.
    pub const RTP_MAX_BIT_RATE: u8 = 0x03;
    /// RTP parameter: minimum RTCP interval, seconds.
    pub const RTP_MIN_RTCP_INTERVAL: u8 = 0x04;
    /// Video RTP parameter: maximum MTU.
    pub const RTP_MAX_MTU: u8 = 0x05;
    /// Audio RTP parameter: comfort-noise payload type.
    pub const RTP_COMFORT_NOISE_PAYLOAD_TYPE: u8 = 0x06;

    // --- Setup Endpoints (118) --------------------------------------------------
    /// Request item: 16-byte session identifier.
    pub const SETUP_SESSION_ID: u8 = 0x01;
    /// Request item: the controller's RTP address.
    pub const SETUP_CONTROLLER_ADDRESS: u8 = 0x03;
    /// Request item: video SRTP parameters.
    pub const SETUP_VIDEO_SRTP_PARAMETERS: u8 = 0x04;
    /// Request item: audio SRTP parameters.
    pub const SETUP_AUDIO_SRTP_PARAMETERS: u8 = 0x05;

    /// Response item: 16-byte session identifier.
    pub const SETUP_RESPONSE_SESSION_ID: u8 = 0x01;
    /// Response item: setup status.
    pub const SETUP_RESPONSE_STATUS: u8 = 0x02;
    /// Response item: the accessory's RTP address.
    pub const SETUP_RESPONSE_ACCESSORY_ADDRESS: u8 = 0x03;
    /// Response item: video SRTP parameters.
    pub const SETUP_RESPONSE_VIDEO_SRTP: u8 = 0x04;
    /// Response item: audio SRTP parameters.
    pub const SETUP_RESPONSE_AUDIO_SRTP: u8 = 0x05;
    /// Response item: video synchronization source.
    pub const SETUP_RESPONSE_VIDEO_SSRC: u8 = 0x06;
    /// Response item: audio synchronization source.
    pub const SETUP_RESPONSE_AUDIO_SSRC: u8 = 0x07;

    /// Setup status: success.
    pub const SETUP_STATUS_SUCCESS: u8 = 0x00;
    /// Setup status: the stream is busy.
    pub const SETUP_STATUS_BUSY: u8 = 0x01;
    /// Setup status: error.
    pub const SETUP_STATUS_ERROR: u8 = 0x02;

    /// Address item: IP version (`0` = IPv4, `1` = IPv6).
    pub const ADDRESS_VERSION: u8 = 0x01;
    /// Address item: the address as a UTF-8 string.
    pub const ADDRESS: u8 = 0x02;
    /// Address item: video RTP port (`u16`).
    pub const ADDRESS_VIDEO_RTP_PORT: u8 = 0x03;
    /// Address item: audio RTP port (`u16`).
    pub const ADDRESS_AUDIO_RTP_PORT: u8 = 0x04;
    /// Address version: IPv4.
    pub const ADDRESS_IPV4: u8 = 0x00;
    /// Address version: IPv6.
    pub const ADDRESS_IPV6: u8 = 0x01;

    /// SRTP item: crypto suite.
    pub const SRTP_CRYPTO_SUITE: u8 = 0x01;
    /// SRTP item: master key.
    pub const SRTP_MASTER_KEY: u8 = 0x02;
    /// SRTP item: master salt.
    pub const SRTP_MASTER_SALT: u8 = 0x03;

    /// One supported video resolution and frame rate.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VideoResolution {
        /// Image width in pixels.
        pub width: u16,
        /// Image height in pixels.
        pub height: u16,
        /// Frames per second.
        pub frame_rate: u8,
    }

    /// H.264 codec parameters.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct VideoCodecParameters {
        /// Supported H.264 profiles.
        pub profile_ids: Vec<u8>,
        /// Supported H.264 levels.
        pub levels: Vec<u8>,
        /// Packetization mode.
        pub packetization_mode: u8,
        /// Coordination-of-video-orientation support, when advertised.
        pub cvo_enabled: Option<bool>,
        /// Coordination-of-video-orientation RTP extension id, when advertised.
        pub cvo_id: Option<u8>,
    }

    /// One supported video codec configuration.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct VideoCodecConfiguration {
        /// Codec type byte.
        pub codec_type: u8,
        /// Codec parameters.
        pub parameters: VideoCodecParameters,
        /// Supported resolutions.
        pub attributes: Vec<VideoResolution>,
    }

    /// Payload of `Supported Video Stream Configuration` (`114`).
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SupportedVideoStreamConfiguration {
        /// Every codec configuration this accessory supports.
        pub codecs: Vec<VideoCodecConfiguration>,
    }

    /// Audio codec parameters.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AudioCodecParameters {
        /// Channel count.
        pub channels: u8,
        /// Bit rate mode.
        pub bit_rate: u8,
        /// Sample rate in kHz.
        pub sample_rate: u8,
        /// Packet time in ms (selected configuration only).
        pub packet_time: Option<u8>,
    }

    /// One supported audio codec configuration.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AudioCodecConfiguration {
        /// Codec type byte.
        pub codec_type: u8,
        /// Codec parameters.
        pub parameters: AudioCodecParameters,
    }

    /// Payload of `Supported Audio Stream Configuration` (`115`).
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SupportedAudioStreamConfiguration {
        /// Every codec configuration this accessory supports.
        pub codecs: Vec<AudioCodecConfiguration>,
        /// Comfort-noise support, when advertised.
        pub comfort_noise_support: Option<u8>,
    }

    /// Payload of `Supported RTP Configuration` (`116`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SupportedRtpConfiguration {
        /// The SRTP crypto suite this accessory supports.
        pub srtp_crypto_suite: u8,
    }

    /// One RTP endpoint address.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RtpAddress {
        /// `0` = IPv4, `1` = IPv6.
        pub version: u8,
        /// The address as text.
        pub address: String,
        /// Video RTP port.
        pub video_port: u16,
        /// Audio RTP port.
        pub audio_port: u16,
    }

    /// SRTP parameters for one stream.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SrtpParameters {
        /// Crypto suite byte.
        pub crypto_suite: u8,
        /// Master key bytes.
        pub master_key: Vec<u8>,
        /// Master salt bytes.
        pub master_salt: Vec<u8>,
    }

    /// Session control block of `Selected RTP Stream Configuration` (`117`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SessionControl {
        /// 16-byte session identifier.
        pub session_id: [u8; 16],
        /// Session command byte.
        pub command: u8,
    }

    /// RTP parameters of a selected video or audio stream.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct RtpParameters {
        /// Payload type.
        pub payload_type: Option<u8>,
        /// Synchronization source.
        pub ssrc: Option<u32>,
        /// Maximum bit rate.
        pub max_bit_rate: Option<u16>,
        /// Minimum RTCP interval, seconds.
        pub min_rtcp_interval: Option<u8>,
        /// Maximum MTU (video only).
        pub max_mtu: Option<u16>,
        /// Comfort-noise payload type (audio only).
        pub comfort_noise_payload_type: Option<u8>,
    }

    /// Payload of `Selected RTP Stream Configuration` (`117`).
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SelectedRtpStreamConfiguration {
        /// Session control block, when present.
        pub session_control: Option<SessionControl>,
        /// Selected video parameters, when present.
        pub video: Option<SelectedVideoParameters>,
        /// Selected audio parameters, when present.
        pub audio: Option<SelectedAudioParameters>,
    }

    /// Selected video parameters.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SelectedVideoParameters {
        /// Codec type byte.
        pub codec_type: u8,
        /// Codec parameters.
        pub parameters: VideoCodecParameters,
        /// Selected resolution.
        pub attributes: Option<VideoResolution>,
        /// RTP parameters.
        pub rtp: RtpParameters,
    }

    /// Selected audio parameters.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SelectedAudioParameters {
        /// Codec type byte.
        pub codec_type: u8,
        /// Codec parameters.
        pub parameters: AudioCodecParameters,
        /// RTP parameters.
        pub rtp: RtpParameters,
        /// Comfort noise byte, when present.
        pub comfort_noise: Option<u8>,
    }

    /// What a controller writes to `Setup Endpoints` (`118`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SetupEndpointsRequest {
        /// 16-byte session identifier.
        pub session_id: [u8; 16],
        /// The controller's RTP address.
        pub controller_address: Option<RtpAddress>,
        /// Video SRTP parameters.
        pub video_srtp: Option<SrtpParameters>,
        /// Audio SRTP parameters.
        pub audio_srtp: Option<SrtpParameters>,
    }

    /// What an accessory answers `Setup Endpoints` with.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SetupEndpointsResponse {
        /// 16-byte session identifier.
        pub session_id: [u8; 16],
        /// Setup status byte.
        pub status: u8,
        /// The accessory's RTP address.
        pub accessory_address: Option<RtpAddress>,
        /// Video SRTP parameters.
        pub video_srtp: Option<SrtpParameters>,
        /// Audio SRTP parameters.
        pub audio_srtp: Option<SrtpParameters>,
        /// Video synchronization source.
        pub video_ssrc: Option<u32>,
        /// Audio synchronization source.
        pub audio_ssrc: Option<u32>,
    }

    /// Payload of `Streaming Status` (`120`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct StreamingStatus {
        /// One of [`STREAMING_AVAILABLE`], [`STREAMING_IN_USE`], [`STREAMING_UNAVAILABLE`].
        pub status: u8,
    }

    // --- codecs ----------------------------------------------------------------

    impl SupportedVideoStreamConfiguration {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut outer = TlvList::new();
            for codec in &self.codecs {
                let mut inner = TlvList::new();
                inner.push_u8(VIDEO_CODEC_TYPE, codec.codec_type);
                inner.push(VIDEO_CODEC_PARAMETERS, codec.parameters.encode());
                for attribute in &codec.attributes {
                    inner.push(VIDEO_ATTRIBUTES, attribute.encode());
                }
                outer.push(VIDEO_CODEC_CONFIGURATION, inner.encode());
            }
            outer.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let items = decode(bytes).ok()?;
            let mut codecs = Vec::new();
            for item in items {
                if item.tag != VIDEO_CODEC_CONFIGURATION {
                    continue;
                }
                // Raw `decode` (not `TlvList::decode`) so the repeated `VIDEO_ATTRIBUTES`
                // items separated by `0xFF` stay separate records.
                let inner_items = decode(&item.value).ok()?;
                let mut codec_type = None;
                let mut parameters = VideoCodecParameters::default();
                let mut attributes = Vec::new();
                for entry in inner_items {
                    match entry.tag {
                        VIDEO_CODEC_TYPE => codec_type = entry.value.first().copied(),
                        VIDEO_CODEC_PARAMETERS => {
                            parameters =
                                VideoCodecParameters::decode(&entry.value).unwrap_or_default();
                        }
                        VIDEO_ATTRIBUTES => {
                            if let Some(resolution) = VideoResolution::decode(&entry.value) {
                                attributes.push(resolution);
                            }
                        }
                        _ => {}
                    }
                }
                codecs.push(VideoCodecConfiguration {
                    codec_type: codec_type?,
                    parameters,
                    attributes,
                });
            }
            Some(Self { codecs })
        }
    }

    impl VideoCodecParameters {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            for profile in &self.profile_ids {
                list.push_u8(VIDEO_PROFILE_ID, *profile);
            }
            for level in &self.levels {
                list.push_u8(VIDEO_LEVEL, *level);
            }
            list.push_u8(VIDEO_PACKETIZATION_MODE, self.packetization_mode);
            if let Some(enabled) = self.cvo_enabled {
                list.push_u8(VIDEO_CVO_ENABLED, u8::from(enabled));
            }
            if let Some(id) = self.cvo_id {
                list.push_u8(VIDEO_CVO_ID, id);
            }
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let items = decode(bytes).ok()?;
            let mut out = Self::default();
            for item in items {
                match item.tag {
                    VIDEO_PROFILE_ID => out.profile_ids.extend(item.value.first().copied()),
                    VIDEO_LEVEL => out.levels.extend(item.value.first().copied()),
                    VIDEO_PACKETIZATION_MODE => {
                        out.packetization_mode = *item.value.first().unwrap_or(&0);
                    }
                    VIDEO_CVO_ENABLED => out.cvo_enabled = Some(item.value.first() != Some(&0)),
                    VIDEO_CVO_ID => out.cvo_id = item.value.first().copied(),
                    _ => {}
                }
            }
            Some(out)
        }
    }

    impl VideoResolution {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            list.push(IMAGE_WIDTH, self.width.to_le_bytes().to_vec());
            list.push(IMAGE_HEIGHT, self.height.to_le_bytes().to_vec());
            list.push_u8(FRAME_RATE, self.frame_rate);
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let list = TlvList::decode(bytes).ok()?;
            Some(Self {
                width: le_u16(list.get(IMAGE_WIDTH)?)?,
                height: le_u16(list.get(IMAGE_HEIGHT)?)?,
                frame_rate: *list.get(FRAME_RATE)?.first()?,
            })
        }
    }

    impl SupportedAudioStreamConfiguration {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut outer = TlvList::new();
            for codec in &self.codecs {
                let mut inner = TlvList::new();
                inner.push_u8(AUDIO_CODEC_TYPE, codec.codec_type);
                inner.push(AUDIO_CODEC_PARAMETERS, codec.parameters.encode());
                outer.push(AUDIO_CODEC_CONFIGURATION, inner.encode());
            }
            if let Some(comfort) = self.comfort_noise_support {
                outer.push_u8(AUDIO_COMFORT_NOISE_SUPPORT, comfort);
            }
            outer.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let items = decode(bytes).ok()?;
            let mut codecs = Vec::new();
            let mut comfort_noise_support = None;
            for item in items {
                match item.tag {
                    AUDIO_CODEC_CONFIGURATION => {
                        let inner = TlvList::decode(&item.value).ok()?;
                        let codec_type = inner.get_u8(AUDIO_CODEC_TYPE).ok().flatten()?;
                        let parameters = inner
                            .get(AUDIO_CODEC_PARAMETERS)
                            .and_then(AudioCodecParameters::decode)?;
                        codecs.push(AudioCodecConfiguration {
                            codec_type,
                            parameters,
                        });
                    }
                    AUDIO_COMFORT_NOISE_SUPPORT => {
                        comfort_noise_support = item.value.first().copied();
                    }
                    _ => {}
                }
            }
            Some(Self {
                codecs,
                comfort_noise_support,
            })
        }
    }

    impl AudioCodecParameters {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            list.push_u8(AUDIO_CHANNEL, self.channels);
            list.push_u8(AUDIO_BIT_RATE, self.bit_rate);
            list.push_u8(AUDIO_SAMPLE_RATE, self.sample_rate);
            if let Some(packet_time) = self.packet_time {
                list.push_u8(AUDIO_PACKET_TIME, packet_time);
            }
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let list = TlvList::decode(bytes).ok()?;
            Some(Self {
                channels: *list.get(AUDIO_CHANNEL)?.first()?,
                bit_rate: *list.get(AUDIO_BIT_RATE)?.first()?,
                sample_rate: *list.get(AUDIO_SAMPLE_RATE)?.first()?,
                packet_time: list.get(AUDIO_PACKET_TIME).and_then(|b| b.first().copied()),
            })
        }
    }

    impl SupportedRtpConfiguration {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            list.push_u8(SUPPORTED_SRTP_CRYPTO_SUITE, self.srtp_crypto_suite);
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let list = TlvList::decode(bytes).ok()?;
            Some(Self {
                srtp_crypto_suite: *list.get(SUPPORTED_SRTP_CRYPTO_SUITE)?.first()?,
            })
        }
    }

    impl StreamingStatus {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            list.push_u8(STREAMING_STATUS_STATUS, self.status);
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let list = TlvList::decode(bytes).ok()?;
            Some(Self {
                status: *list.get(STREAMING_STATUS_STATUS)?.first()?,
            })
        }
    }

    impl RtpAddress {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            list.push_u8(ADDRESS_VERSION, self.version);
            list.push(ADDRESS, self.address.as_bytes().to_vec());
            list.push(ADDRESS_VIDEO_RTP_PORT, self.video_port.to_le_bytes().to_vec());
            list.push(ADDRESS_AUDIO_RTP_PORT, self.audio_port.to_le_bytes().to_vec());
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let list = TlvList::decode(bytes).ok()?;
            Some(Self {
                version: *list.get(ADDRESS_VERSION)?.first()?,
                address: String::from_utf8(list.get(ADDRESS)?.to_vec()).ok()?,
                video_port: le_u16(list.get(ADDRESS_VIDEO_RTP_PORT)?)?,
                audio_port: le_u16(list.get(ADDRESS_AUDIO_RTP_PORT)?)?,
            })
        }
    }

    impl SrtpParameters {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            list.push_u8(SRTP_CRYPTO_SUITE, self.crypto_suite);
            list.push(SRTP_MASTER_KEY, self.master_key.clone());
            list.push(SRTP_MASTER_SALT, self.master_salt.clone());
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let list = TlvList::decode(bytes).ok()?;
            Some(Self {
                crypto_suite: *list.get(SRTP_CRYPTO_SUITE)?.first()?,
                master_key: list.get(SRTP_MASTER_KEY)?.to_vec(),
                master_salt: list.get(SRTP_MASTER_SALT)?.to_vec(),
            })
        }
    }

    impl RtpParameters {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            if let Some(payload) = self.payload_type {
                list.push_u8(RTP_PAYLOAD_TYPE, payload);
            }
            if let Some(ssrc) = self.ssrc {
                list.push(RTP_SYNCHRONIZATION_SOURCE, ssrc.to_le_bytes().to_vec());
            }
            if let Some(bit_rate) = self.max_bit_rate {
                list.push(RTP_MAX_BIT_RATE, bit_rate.to_le_bytes().to_vec());
            }
            if let Some(interval) = self.min_rtcp_interval {
                list.push_u8(RTP_MIN_RTCP_INTERVAL, interval);
            }
            if let Some(mtu) = self.max_mtu {
                list.push(RTP_MAX_MTU, mtu.to_le_bytes().to_vec());
            }
            if let Some(comfort) = self.comfort_noise_payload_type {
                list.push_u8(RTP_COMFORT_NOISE_PAYLOAD_TYPE, comfort);
            }
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let list = TlvList::decode(bytes).ok()?;
            Some(Self {
                payload_type: list.get(RTP_PAYLOAD_TYPE).and_then(|b| b.first().copied()),
                ssrc: list.get(RTP_SYNCHRONIZATION_SOURCE).and_then(le_u32),
                max_bit_rate: list.get(RTP_MAX_BIT_RATE).and_then(le_u16),
                min_rtcp_interval: list.get(RTP_MIN_RTCP_INTERVAL).and_then(|b| b.first().copied()),
                max_mtu: list.get(RTP_MAX_MTU).and_then(le_u16),
                comfort_noise_payload_type: list
                    .get(RTP_COMFORT_NOISE_PAYLOAD_TYPE)
                    .and_then(|b| b.first().copied()),
            })
        }
    }

    impl SelectedVideoParameters {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            list.push_u8(VIDEO_CODEC_TYPE, self.codec_type);
            list.push(VIDEO_CODEC_PARAMETERS, self.parameters.encode());
            if let Some(attributes) = &self.attributes {
                list.push(VIDEO_ATTRIBUTES, attributes.encode());
            }
            list.push(SELECTED_VIDEO_RTP_PARAMETERS, self.rtp.encode());
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let list = TlvList::decode(bytes).ok()?;
            Some(Self {
                codec_type: *list.get(VIDEO_CODEC_TYPE)?.first()?,
                parameters: list
                    .get(VIDEO_CODEC_PARAMETERS)
                    .and_then(VideoCodecParameters::decode)
                    .unwrap_or_default(),
                attributes: list.get(VIDEO_ATTRIBUTES).and_then(VideoResolution::decode),
                rtp: list
                    .get(SELECTED_VIDEO_RTP_PARAMETERS)
                    .and_then(RtpParameters::decode)
                    .unwrap_or_default(),
            })
        }
    }

    impl SelectedAudioParameters {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            list.push_u8(AUDIO_CODEC_TYPE, self.codec_type);
            list.push(AUDIO_CODEC_PARAMETERS, self.parameters.encode());
            list.push(SELECTED_AUDIO_RTP_PARAMETERS, self.rtp.encode());
            if let Some(comfort) = self.comfort_noise {
                list.push_u8(SELECTED_AUDIO_COMFORT_NOISE, comfort);
            }
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let list = TlvList::decode(bytes).ok()?;
            Some(Self {
                codec_type: *list.get(AUDIO_CODEC_TYPE)?.first()?,
                parameters: list
                    .get(AUDIO_CODEC_PARAMETERS)
                    .and_then(AudioCodecParameters::decode)?,
                rtp: list
                    .get(SELECTED_AUDIO_RTP_PARAMETERS)
                    .and_then(RtpParameters::decode)
                    .unwrap_or_default(),
                comfort_noise: list
                    .get(SELECTED_AUDIO_COMFORT_NOISE)
                    .and_then(|b| b.first().copied()),
            })
        }
    }

    impl SelectedRtpStreamConfiguration {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            if let Some(control) = &self.session_control {
                let mut inner = TlvList::new();
                inner.push(SESSION_IDENTIFIER, control.session_id.to_vec());
                inner.push_u8(SESSION_COMMAND, control.command);
                list.push(SELECTED_SESSION_CONTROL, inner.encode());
            }
            if let Some(video) = &self.video {
                list.push(SELECTED_VIDEO_PARAMETERS, video.encode());
            }
            if let Some(audio) = &self.audio {
                list.push(SELECTED_AUDIO_PARAMETERS, audio.encode());
            }
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let list = TlvList::decode(bytes).ok()?;
            let session_control = list.get(SELECTED_SESSION_CONTROL).and_then(|bytes| {
                let inner = TlvList::decode(bytes).ok()?;
                let id = inner.get(SESSION_IDENTIFIER)?;
                if id.len() != 16 {
                    return None;
                }
                let mut session_id = [0u8; 16];
                session_id.copy_from_slice(id);
                Some(SessionControl {
                    session_id,
                    command: *inner.get(SESSION_COMMAND)?.first()?,
                })
            });
            Some(Self {
                session_control,
                video: list
                    .get(SELECTED_VIDEO_PARAMETERS)
                    .and_then(SelectedVideoParameters::decode),
                audio: list
                    .get(SELECTED_AUDIO_PARAMETERS)
                    .and_then(SelectedAudioParameters::decode),
            })
        }
    }

    impl SetupEndpointsRequest {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            list.push(SETUP_SESSION_ID, self.session_id.to_vec());
            if let Some(address) = &self.controller_address {
                list.push(SETUP_CONTROLLER_ADDRESS, address.encode());
            }
            if let Some(video) = &self.video_srtp {
                list.push(SETUP_VIDEO_SRTP_PARAMETERS, video.encode());
            }
            if let Some(audio) = &self.audio_srtp {
                list.push(SETUP_AUDIO_SRTP_PARAMETERS, audio.encode());
            }
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let list = TlvList::decode(bytes).ok()?;
            let id = list.get(SETUP_SESSION_ID)?;
            if id.len() != 16 {
                return None;
            }
            let mut session_id = [0u8; 16];
            session_id.copy_from_slice(id);
            Some(Self {
                session_id,
                controller_address: list
                    .get(SETUP_CONTROLLER_ADDRESS)
                    .and_then(RtpAddress::decode),
                video_srtp: list
                    .get(SETUP_VIDEO_SRTP_PARAMETERS)
                    .and_then(SrtpParameters::decode),
                audio_srtp: list
                    .get(SETUP_AUDIO_SRTP_PARAMETERS)
                    .and_then(SrtpParameters::decode),
            })
        }
    }

    impl SetupEndpointsResponse {
        /// Encodes to TLV8 wire bytes.
        pub fn encode(&self) -> Vec<u8> {
            let mut list = TlvList::new();
            list.push(SETUP_RESPONSE_SESSION_ID, self.session_id.to_vec());
            list.push_u8(SETUP_RESPONSE_STATUS, self.status);
            if let Some(address) = &self.accessory_address {
                list.push(SETUP_RESPONSE_ACCESSORY_ADDRESS, address.encode());
            }
            if let Some(video) = &self.video_srtp {
                list.push(SETUP_RESPONSE_VIDEO_SRTP, video.encode());
            }
            if let Some(audio) = &self.audio_srtp {
                list.push(SETUP_RESPONSE_AUDIO_SRTP, audio.encode());
            }
            if let Some(ssrc) = self.video_ssrc {
                list.push(SETUP_RESPONSE_VIDEO_SSRC, ssrc.to_le_bytes().to_vec());
            }
            if let Some(ssrc) = self.audio_ssrc {
                list.push(SETUP_RESPONSE_AUDIO_SSRC, ssrc.to_le_bytes().to_vec());
            }
            list.encode()
        }

        /// Decodes TLV8 wire bytes.
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let list = TlvList::decode(bytes).ok()?;
            let id = list.get(SETUP_RESPONSE_SESSION_ID)?;
            if id.len() != 16 {
                return None;
            }
            let mut session_id = [0u8; 16];
            session_id.copy_from_slice(id);
            Some(Self {
                session_id,
                status: *list.get(SETUP_RESPONSE_STATUS)?.first()?,
                accessory_address: list
                    .get(SETUP_RESPONSE_ACCESSORY_ADDRESS)
                    .and_then(RtpAddress::decode),
                video_srtp: list
                    .get(SETUP_RESPONSE_VIDEO_SRTP)
                    .and_then(SrtpParameters::decode),
                audio_srtp: list
                    .get(SETUP_RESPONSE_AUDIO_SRTP)
                    .and_then(SrtpParameters::decode),
                video_ssrc: list.get(SETUP_RESPONSE_VIDEO_SSRC).and_then(le_u32),
                audio_ssrc: list.get(SETUP_RESPONSE_AUDIO_SSRC).and_then(le_u32),
            })
        }
    }

    /// Builds the default `Supported Video Stream Configuration` this bridge advertises.
    ///
    /// The resolutions are the ones Apple Home requires a HAP camera to offer; a provider
    /// that cannot serve one of them must advertise its own configuration instead.
    pub fn default_supported_video_stream_configuration() -> SupportedVideoStreamConfiguration {
        SupportedVideoStreamConfiguration {
            codecs: vec![VideoCodecConfiguration {
                codec_type: VIDEO_CODEC_H264,
                parameters: VideoCodecParameters {
                    profile_ids: vec![0x00, 0x01, 0x02],
                    levels: vec![0x00, 0x01, 0x02],
                    packetization_mode: PACKETIZATION_MODE_NON_INTERLEAVED,
                    cvo_enabled: None,
                    cvo_id: None,
                },
                attributes: vec![
                    VideoResolution {
                        width: 1920,
                        height: 1080,
                        frame_rate: 30,
                    },
                    VideoResolution {
                        width: 1280,
                        height: 720,
                        frame_rate: 30,
                    },
                    VideoResolution {
                        width: 640,
                        height: 480,
                        frame_rate: 30,
                    },
                ],
            }],
        }
    }

    fn le_u16(bytes: &[u8]) -> Option<u16> {
        if bytes.len() != 2 {
            return None;
        }
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn le_u32(bytes: &[u8]) -> Option<u32> {
        if bytes.len() != 4 {
            return None;
        }
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Separator tag, re-exported for callers that build camera TLV8 lists by hand.
    pub const SEPARATOR: u8 = TlvTag::SEPARATOR;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_fragmented_over_255_bytes() {
        let large_key: Vec<u8> = (0..600).map(|i| (i % 251) as u8).collect();
        let mut list = TlvList::new();
        list.push_u8(TlvTag::STATE, 0x02)
            .push(TlvTag::PUBLIC_KEY, large_key.clone())
            .push(TlvTag::SALT, vec![0xAB; 16]);

        let wire = list.encode();
        // 600 bytes -> 255 + 255 + 90 = 3 fragments -> 3 * 2 = 6 header bytes
        // Plus State (3 bytes) + Salt (18 bytes) = 627 bytes total.
        assert_eq!(wire.len(), 3 + (257 + 257 + 92) + 18);

        let decoded = TlvList::decode(&wire).expect("decode must succeed");
        assert_eq!(decoded.require_u8(TlvTag::STATE).unwrap(), 0x02);
        assert_eq!(decoded.require(TlvTag::PUBLIC_KEY).unwrap(), &large_key[..]);
        assert_eq!(decoded.require(TlvTag::SALT).unwrap(), &[0xAB; 16]);
    }

    #[test]
    fn roundtrip_exact_multiple_of_255_bytes() {
        let payload = vec![0x42; 510];
        let encoded = encode(&[TlvItem::new(TlvTag::ENCRYPTED_DATA, payload.clone())]);
        assert_eq!(encoded.len(), 257 + 257);
        let decoded = decode(&encoded).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].value, payload);
    }

    #[test]
    fn separator_preserves_repeated_records() {
        let mut list = TlvList::new();
        list.push(TlvTag::IDENTIFIER, b"ctrl-1".to_vec())
            .push_u8(TlvTag::PERMISSIONS, 0x01)
            .push_separator()
            .push(TlvTag::IDENTIFIER, b"ctrl-2".to_vec())
            .push_u8(TlvTag::PERMISSIONS, 0x00);

        let wire = list.encode();
        let decoded = TlvList::decode(&wire).unwrap();
        let groups = decoded.split_by_separator();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].require(TlvTag::IDENTIFIER).unwrap(), b"ctrl-1");
        assert_eq!(groups[1].require(TlvTag::IDENTIFIER).unwrap(), b"ctrl-2");
    }

    #[test]
    fn rejects_truncated_frame() {
        assert!(matches!(
            decode(&[TlvTag::PUBLIC_KEY, 10, 1, 2, 3]),
            Err(TlvError::Truncated { offset: 0 })
        ));
    }

    #[test]
    fn rejects_non_empty_separator() {
        assert!(matches!(
            decode(&[TlvTag::SEPARATOR, 1, 0x00]),
            Err(TlvError::NonEmptySeparator { len: 1 })
        ));
    }

    // -- camera TLV8 payloads -------------------------------------------------

    #[test]
    fn supported_video_stream_configuration_round_trips() {
        let config = camera::default_supported_video_stream_configuration();
        let wire = config.encode();
        let decoded = camera::SupportedVideoStreamConfiguration::decode(&wire)
            .expect("decodes");
        assert_eq!(decoded, config);
        assert_eq!(decoded.codecs.len(), 1);
        assert_eq!(
            decoded.codecs[0].attributes.len(),
            3,
            "repeated resolution records must survive the separator encoding"
        );
        assert_eq!(decoded.codecs[0].attributes[0].width, 1920);
        assert_eq!(decoded.codecs[0].parameters.profile_ids.len(), 3);
    }

    #[test]
    fn supported_audio_and_rtp_configurations_round_trip() {
        let audio = camera::SupportedAudioStreamConfiguration {
            codecs: vec![
                camera::AudioCodecConfiguration {
                    codec_type: camera::AUDIO_CODEC_AAC_ELD,
                    parameters: camera::AudioCodecParameters {
                        channels: 1,
                        bit_rate: 0,
                        sample_rate: 16,
                        packet_time: Some(30),
                    },
                },
                camera::AudioCodecConfiguration {
                    codec_type: camera::AUDIO_CODEC_OPUS,
                    parameters: camera::AudioCodecParameters {
                        channels: 2,
                        bit_rate: 1,
                        sample_rate: 24,
                        packet_time: None,
                    },
                },
            ],
            comfort_noise_support: Some(1),
        };
        let wire = audio.encode();
        assert_eq!(
            camera::SupportedAudioStreamConfiguration::decode(&wire),
            Some(audio)
        );

        let rtp = camera::SupportedRtpConfiguration {
            srtp_crypto_suite: camera::SRTP_AES_CM_128_HMAC_SHA1_80,
        };
        assert_eq!(
            camera::SupportedRtpConfiguration::decode(&rtp.encode()),
            Some(rtp)
        );
    }

    #[test]
    fn streaming_status_round_trips() {
        for status in [
            camera::STREAMING_AVAILABLE,
            camera::STREAMING_IN_USE,
            camera::STREAMING_UNAVAILABLE,
        ] {
            let payload = camera::StreamingStatus { status };
            assert_eq!(
                camera::StreamingStatus::decode(&payload.encode()),
                Some(payload)
            );
        }
    }

    #[test]
    fn setup_endpoints_request_and_response_round_trip() {
        let request = camera::SetupEndpointsRequest {
            session_id: [3u8; 16],
            controller_address: Some(camera::RtpAddress {
                version: camera::ADDRESS_IPV4,
                address: "192.0.2.10".to_string(),
                video_port: 51_000,
                audio_port: 51_002,
            }),
            video_srtp: Some(camera::SrtpParameters {
                crypto_suite: camera::SRTP_AES_CM_128_HMAC_SHA1_80,
                master_key: vec![1u8; 16],
                master_salt: vec![2u8; 14],
            }),
            audio_srtp: Some(camera::SrtpParameters {
                crypto_suite: camera::SRTP_AES_CM_128_HMAC_SHA1_80,
                master_key: vec![3u8; 16],
                master_salt: vec![4u8; 14],
            }),
        };
        let wire = request.encode();
        assert_eq!(
            camera::SetupEndpointsRequest::decode(&wire),
            Some(request.clone())
        );

        let response = camera::SetupEndpointsResponse {
            session_id: request.session_id,
            status: camera::SETUP_STATUS_SUCCESS,
            accessory_address: Some(camera::RtpAddress {
                version: camera::ADDRESS_IPV6,
                address: "2001:db8::1".to_string(),
                video_port: 6_000,
                audio_port: 6_002,
            }),
            video_srtp: request.video_srtp.clone(),
            audio_srtp: request.audio_srtp.clone(),
            video_ssrc: Some(0xDEAD_BEEF),
            audio_ssrc: Some(0x0BAD_F00D),
        };
        assert_eq!(
            camera::SetupEndpointsResponse::decode(&response.encode()),
            Some(response)
        );
    }

    #[test]
    fn selected_rtp_stream_configuration_round_trips() {
        let selected = camera::SelectedRtpStreamConfiguration {
            session_control: Some(camera::SessionControl {
                session_id: [9u8; 16],
                command: camera::SESSION_START,
            }),
            video: Some(camera::SelectedVideoParameters {
                codec_type: camera::VIDEO_CODEC_H264,
                parameters: camera::VideoCodecParameters {
                    profile_ids: vec![0x02],
                    levels: vec![0x02],
                    packetization_mode: camera::PACKETIZATION_MODE_NON_INTERLEAVED,
                    cvo_enabled: Some(true),
                    cvo_id: Some(5),
                },
                attributes: Some(camera::VideoResolution {
                    width: 1280,
                    height: 720,
                    frame_rate: 30,
                }),
                rtp: camera::RtpParameters {
                    payload_type: Some(99),
                    ssrc: Some(1_234),
                    max_bit_rate: Some(800),
                    min_rtcp_interval: Some(5),
                    max_mtu: Some(1378),
                    comfort_noise_payload_type: None,
                },
            }),
            audio: Some(camera::SelectedAudioParameters {
                codec_type: camera::AUDIO_CODEC_OPUS,
                parameters: camera::AudioCodecParameters {
                    channels: 1,
                    bit_rate: 0,
                    sample_rate: 16,
                    packet_time: Some(30),
                },
                rtp: camera::RtpParameters {
                    payload_type: Some(110),
                    ssrc: Some(4_321),
                    max_bit_rate: Some(24),
                    min_rtcp_interval: Some(5),
                    max_mtu: None,
                    comfort_noise_payload_type: Some(13),
                },
                comfort_noise: Some(1),
            }),
        };
        let wire = selected.encode();
        assert_eq!(
            camera::SelectedRtpStreamConfiguration::decode(&wire),
            Some(selected)
        );
    }

    #[test]
    fn camera_decoders_reject_garbage_without_panicking() {
        assert_eq!(camera::SupportedVideoStreamConfiguration::decode(&[]), Some(
            camera::SupportedVideoStreamConfiguration { codecs: Vec::new() }
        ));
        assert_eq!(camera::StreamingStatus::decode(&[]), None);
        assert_eq!(camera::SupportedRtpConfiguration::decode(&[0x01, 0x01, 0x00]), None);
        assert_eq!(camera::SetupEndpointsRequest::decode(&[0x01, 0x02, 0x00, 0x00]), None);
        assert_eq!(camera::VideoResolution::decode(&[0x01, 0x01, 0x00]), None);
        assert_eq!(camera::AudioCodecParameters::decode(&[]), None);
    }
}
