//! `wrath-adapter-cast`: a clean-room, local-first adapter for Google Cast receivers
//! (Chromecast, Chromecast Audio, Nest speakers and displays).
//!
//! A Cast receiver is reached entirely on the local network: multicast DNS for discovery, then one
//! TLS connection on TCP port 8009 speaking CastV2 — a length-prefixed protobuf envelope carrying
//! JSON payloads in a handful of namespaces. There is no cloud in this adapter and no vendor SDK:
//! every byte on the wire is described here from the public Cast protocol documentation and the
//! protocol-buffer encoding rules.
//!
//! # The split
//!
//! - **The pure core** (always compiled) is a set of functions from values to values:
//!   [`pb`] reads and writes protobuf wire primitives, [`frame`] owns the `CastMessage` envelope
//!   and its 4-byte length prefix, [`namespace`] owns the JSON vocabulary of the four standard
//!   namespaces, [`endpoint`] decides which network locations are safe, [`discovery`] reads an
//!   mDNS announcement, [`schema`] owns the Wrath vocabulary, and [`codec`] reduces all of it
//!   into [`ThingDelta`](wrath_adapter_sdk::pure::ThingDelta)s and plans messages. Nothing in
//!   those modules opens a socket, reads a clock, takes a lock or spawns a task, which is what
//!   `tests/boundary_rules.rs` enforces.
//! - **The shell** ([`host`], feature `host`) performs the calls the core planned: it owns the
//!   socket, the heartbeat, the reconnect backoff, the manifest and the bus.
//!
//! ```text
//!   mDNS / config ──► endpoint validation ──► connect ──► CastStep plan ──► socket
//!                                                                            │
//!   socket ──► frame::split_frame ──► frame::decode_message ──► CastInput ──► CastCodec
//!                                                                            │
//!                                           ThingDelta ◄─────────────────────┤
//!                                           CastStep   ◄─────────────────────┘
//! ```
//!
//! # Wrath vocabulary
//!
//! | Tag | Role |
//! | --- | --- |
//! | `media_player@1` | normalized player state and control, shared with `wrath-adapter-media` |
//! | `cast.announce@1` | casting one audio or TTS URL with volume control — **`SafetyClass::Critical`** |
//! | `cast.control@1` | seek, load a URI, launch an app, stop an app |
//! | `cast.status@1` | this adapter's own health, as counts and booleans |
//!
//! `media_player@1` is **not** redeclared here: [`schema::media_player_json_schema`] returns the
//! descriptor `wrath-adapter-media` owns, because the core refuses a second registration of one
//! schema name that disagrees with the first.
//!
//! # Sessions
//!
//! A receiver runs applications, and only an application that speaks the media namespace can play
//! anything. Its transport id is the destination every media message must address, so the codec
//! tracks the media sessions a receiver reports and refuses a transport command — play, pause,
//! stop, seek, load — when there is none. Volume and mute are receiver-wide and never need a
//! session.
//!
//! # Announcements
//!
//! An announcement snapshots what a receiver was doing, sets the chime volume unmuted, launches
//! the receiver's own media player when nothing is running, loads the announcement URI, holds for
//! the requested duration and then restores the previous content, volume and mute. The whole
//! sequence is planned by the pure core ([`codec::CastCodec::plan_announce`],
//! [`codec::CastCodec::announce_load_steps`],
//! [`codec::CastCodec::announce_restore_steps`]); the shell only performs it and waits.
//!
//! # Safety
//!
//! - Titles, artists, application names and status text are written by whoever controls the
//!   receiver. They are bounded and stripped of control and bidirectional-override characters
//!   before they reach a payload, and every fact this adapter emits carries
//!   `Origin::ExternalUntrusted`.
//! - Every host is validated by the pure [`endpoint`] module: loopback or RFC 1918 for IPv4, `::1`
//!   or `fc00::/7` for IPv6, a single-label name or a `.local` / `.lan` / `.home.arpa` /
//!   `.localdomain` suffix otherwise. Link-local addresses and the well-known metadata hostnames
//!   are refused, and so is a media URI naming anything else.
//! - A payload is only trusted in its own namespace, so a session cannot forge receiver state.
//! - A plaintext connection is accepted only for a loopback host; a real receiver is reached over
//!   TLS.
//! - `cast.announce@1` is
//!   [`SafetyClass::Critical`](wrath_adapter_sdk::wrath_core::SafetyClass::Critical): an
//!   announcement interrupts playback and can sound like a doorbell, so a receiver that must be
//!   able to announce has to be pinned by the host.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_cast::{codec, namespace};
//! use wrath_adapter_cast::codec::{CastCodec, CastInput, CastState};
//! use wrath_adapter_sdk::pure::PureReducer;
//!
//! // One recorded receiver status, replayed through the same function a live socket would feed.
//! let payload = r#"{"type":"RECEIVER_STATUS","status":{"volume":{"level":0.42,"muted":false}}}"#;
//! let message = namespace::message(
//!     namespace::DEFAULT_RECEIVER_ID,
//!     namespace::DEFAULT_SENDER_ID,
//!     namespace::RECEIVER_NAMESPACE,
//!     &serde_json::from_str::<serde_json::Value>(payload).expect("fixture is json"),
//! )?;
//!
//! let (state, _) = CastCodec::new().step(&CastState::default(), CastInput::Connected {device: "abc123".into()});
//! let (state, outputs) = CastCodec::new().step(
//!     &state,
//!     CastInput::Frame { device: "abc123".to_owned(), message },
//! );
//!
//! let reading = state.devices()["abc123"].reading().unwrap();
//! assert_eq!(codec::device_payload(reading)["volume"], 0.42);
//! assert!(outputs.iter().any(|output| output.delta().is_some()));
//! # Ok::<(), wrath_adapter_sdk::pure::AlgebraError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod codec;
pub mod discovery;
pub mod endpoint;
pub mod frame;
pub mod namespace;
pub mod pb;
pub mod schema;

#[cfg(feature = "host")]
pub mod host;

pub use codec::{
    announce_payload, announcement_finished_input, announcement_started_input, device_id_of,
    device_ids, device_key, device_payload, device_schemas, next_request_id, primary_session,
    snapshot_of, status_key, status_payload, status_schemas, validate_device_id, AnnounceCommand,
    AnnounceKind, AnnouncePlan, Announcement, CastCodec, CastInput, CastOutput, CastState,
    CastStep, ControlAction, ControlCommand, DeviceState as ReceiverState, PlaybackSnapshot,
    PlayerReading as DeviceState, RestoreOutcome,
    SessionRef, DEFAULT_ANNOUNCE_MS, DEFAULT_ANNOUNCE_VOLUME, DEFAULT_CONTENT_TYPE,
    DEVICE_KEY_PREFIX, MAX_ANNOUNCE_MS, MAX_DEVICES, MAX_DEVICE_ID_BYTES, MAX_SEEK_SECS,
    MAX_SESSIONS, MIN_ANNOUNCE_MS, STATUS_KEY,
};
pub use discovery::{
    instance_device_id, is_cast_service, parse_txt, CastTxt, DiscoveryFingerprints, FINGERPRINTS,
    MDNS_SERVICE_TYPE, MDNS_SERVICE_TYPES, TRANSPORT, TXT_KEYS,
};
pub use endpoint::{
    is_lan_host, is_loopback_host, socket_address, validate_host, validate_media_uri,
    validate_port, ALLOWED_MEDIA_SCHEMES, ALLOWED_NAME_SUFFIXES, DEFAULT_CAST_PORT, MAX_URI_BYTES,
    REFUSED_HOST_NAMES,
};
pub use frame::{
    decode_framed, decode_message, encode_framed, encode_message, split_frame, validate_message,
    CastMessage, PayloadType, CAST_PROTOCOL_VERSION, LENGTH_PREFIX_BYTES, MAX_FRAME_BYTES,
    MAX_ID_BYTES, MAX_NAMESPACE_BYTES, MAX_PAYLOAD_BYTES,
};
pub use namespace::{
    connect_payload, get_status_payload, launch_payload, load_payload, media_get_status_payload,
    media_stop_payload, message, parse_event, pause_payload, ping_payload, play_payload,
    pong_payload, seek_payload, set_volume_payload, stop_app_payload, validate_app_id,
    validate_content_id, validate_content_type, validate_endpoint_id, validate_request_id,
    Application, CastEvent, MediaStatusEntry, ReceiverStatus, Volume, CONNECTION_NAMESPACE,
    DEFAULT_MEDIA_RECEIVER_APP_ID, DEFAULT_RECEIVER_ID, DEFAULT_SENDER_ID, HEARTBEAT_NAMESPACE,
    MEDIA_NAMESPACE, RECEIVER_NAMESPACE, STREAM_TYPE_BUFFERED,
};
pub use pb::{
    push_bytes_field, push_string_field, push_tag, push_varint, push_varint_field, read_field,
    read_varint, varint_len, WireValue, MAX_FIELD_NUMBER, MAX_VARINT_BYTES, WIRE_FIXED32,
    WIRE_FIXED64, WIRE_LENGTH, WIRE_VARINT,
};
pub use schema::{
    all_json_schemas, announce_json_schema, control_json_schema, media_player_json_schema,
    status_json_schema, ANNOUNCE_SCHEMA_TAG, CONTROL_SCHEMA_TAG, MEDIA_PLAYER_SCHEMA_TAG,
    STATUS_SCHEMA_TAG,
};

#[cfg(feature = "host")]
pub use host::{
    announce_schema, announce_schema_name, build_cast_adapter, cast_schemas, control_schema,
    control_schema_name, media_player_schema, media_player_schema_name, status_schema,
    status_schema_name, CastAdapter, CastConfig, CastDeviceEndpoint, CastTransport,
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_DEVICE_CIDRS, DEFAULT_HEARTBEAT_INTERVAL,
    DEFAULT_INITIAL_BACKOFF, DEFAULT_MAX_BACKOFF, DEFAULT_NAME, DEFAULT_OWNED_PREFIX,
    MAX_OUTBOUND_QUEUE, MAX_READ_BYTES, MAX_SESSION_WAIT, MIN_HEARTBEAT_INTERVAL,
};
