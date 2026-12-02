//! `totem-adapter-media`: a clean-room normalized media player adapter for Totem.
//!
//! The adapter is split in two, and the split is the point:
//!
//! - **The codec** ([`codec`], always compiled) is a pure function. It turns a
//!   [`MediaFrame`] into `media_player@1` [`ThingDelta`](totem_adapter_sdk::pure::ThingDelta)s
//!   and a `media_player@1` request into the frame that performs it. It holds no credential,
//!   opens no socket, reads no clock and takes no lock, so a recorded frame replays to
//!   exactly the same deltas as a live one.
//! - **The host** (`transport` and `host`, feature `host`) supplies everything a value
//!   cannot: the [`MediaTransport`](transport::MediaTransport) seam (a deterministic mock or
//!   generic HTTP/JSON control through the vault's egress broker), the snapshot interval, the
//!   manifest, the owned prefix and the single event loop that folds each frame back into
//!   state.
//!
//! ```text
//!   MediaTransport --snapshot--> MediaFrame::Snapshot --> MediaCodec --> ThingDelta --> bus
//!   bus --> media_player@1 request --> MediaCodec --> MediaFrame::Control --> MediaTransport
//! ```
//!
//! # Dialects
//!
//! Player families disagree about field names, so [`MediaDialect`](codec::MediaDialect) names
//! the shape a transport reports and the codec reads it. Six are supported — a plain generic
//! object, a TV, a speaker, an Apple-TV-style streamer, a Sonos-style multi-room speaker and a
//! Cast-style receiver — and every unknown or missing field degrades to
//! [`PlaybackState::Idle`](schema::PlaybackState::Idle) or `None` instead of failing.
//!
//! # Safety
//!
//! Titles, artists, app names and source names are written by whoever controls the player.
//! They are copied verbatim into payloads after being bounded and stripped of control and
//! bidirectional-override characters, and every fact this adapter emits carries
//! `Origin::ExternalUntrusted` — [`build_media_interpreter`](host::build_media_interpreter)
//! refuses bindings that would claim otherwise, so vendor text can never be laundered into
//! trustworthy local state.
//!
//! A player id that is not one safe path segment never becomes a thing key or a URL path, and
//! a key this adapter does not own never becomes a command.
//!
//! # The adapter's own status
//!
//! Everything above is about *players*. The adapter itself is observable too: every snapshot
//! upserts a `media.status@1` thing at [`codec::STATUS_KEY`], under the adapter's owned
//! prefix, carrying how many players the frame reported and published, how much of the
//! lifetime player budget is spent, and how the transport is doing. A source that burns the
//! budget, or an endpoint that keeps failing, is therefore a fact on the bus rather than
//! silence — RULES.md rule 4, "everything is observable". The payload is counts and booleans
//! only; no vendor text ever reaches it.
//!
//! # Egress
//!
//! A transport that needs the network declares it ([`transport::MediaTransport::REQUIRES_EGRESS`])
//! and is **refused** by [`build_media_interpreter`], whose manifest declares no egress.
//! [`build_media_http_adapter`] is the only path that egresses, and it installs the widened
//! manifest in the supervisor and binds the same value into the transport the egress broker
//! checks.
//!
//! # Example
//!
//! ```
//! use totem_adapter_media::{MediaCodec, MediaDialect, MediaFrame, RawPlayer, TransportHealth};
//! use totem_adapter_sdk::pure::StreamAdapter;
//!
//! let codec = MediaCodec::new();
//! let frame = MediaFrame::Snapshot {
//!     players: vec![RawPlayer {
//!         id: "player-1".to_string(),
//!         dialect: MediaDialect::Generic,
//!         raw: serde_json::json!({ "state": "playing", "volume": 0.5 }),
//!     }],
//!     health: TransportHealth::healthy(),
//! };
//!
//! // No network, no clock, no credential: a frame in, deltas out.
//! let (state, deltas) = codec.decode_frame(&Default::default(), frame)?;
//! assert_eq!(deltas.len(), 2, "one player upsert and one status upsert");
//! assert_eq!(deltas[0].key().as_str(), "players/player-1");
//! assert_eq!(deltas[1].key().as_str(), "status");
//! assert_eq!(state.len(), 1);
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod codec;
pub mod schema;

#[cfg(feature = "host")]
pub mod host;
#[cfg(feature = "host")]
pub mod transport;

pub use codec::{
    player_key, player_state_from_raw, status_key, validate_player_id, MediaCodec, MediaCodecState,
    MediaDialect, MediaFrame, RawPlayer, TransportHealth, MAX_KNOWN_PLAYERS, MAX_LIFETIME_PLAYERS,
    MAX_PLAYER_ID_CHARS, PLAYER_KEY_PREFIX, STATUS_KEY,
};
pub use schema::{
    is_forbidden_char, media_player_json_schema, media_status_json_schema, normalize_volume,
    normalize_volume_percent, sanitize_text, MediaCommand, MediaPlayerState, MediaStatusState,
    PlaybackState, MAX_TEXT_CHARS, MAX_VENDOR_WORD_CHARS, MEDIA_PLAYER_SCHEMA_TAG,
    MEDIA_STATUS_SCHEMA_TAG,
};

#[cfg(feature = "host")]
pub use host::{
    build_media_http_adapter, build_media_interpreter, build_media_interpreter_with_period,
    build_media_interpreter_with_policy, media_player_schema, media_player_schema_name,
    media_status_schema, media_status_schema_name, with_media_egress, MediaConfig, MediaEgress,
    MediaFrameTransport, MediaHttpAdapter, DEFAULT_MIN_FAILURE_WINDOW, DEFAULT_NAME,
    DEFAULT_OWNED_PREFIX, DEFAULT_SNAPSHOT_PERIOD, MAX_CONSECUTIVE_SNAPSHOT_FAILURES,
};
#[cfg(feature = "host")]
pub use transport::{
    vendor_state_word, HttpJsonMediaTransport, HttpMediaAuth, MediaTransport, MediaTransportError,
    MockCommandRecord, MockMediaTransport, MockPlayer, MockTrack, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_REQUEST_TIMEOUT, MAX_COMMAND_LOG, MAX_MOCK_PLAYERS,
};
