//! `totem-adapter-appletv`: a clean-room, local-first adapter for Apple TV and AirPlay 2.
//!
//! An Apple TV is reached entirely on the household network: AirPlay over HTTP on port 7000,
//! Companion Link over TCP for remote control and now-playing metadata, and multicast DNS for
//! discovery. There is no cloud in this adapter and no vendor SDK — every byte on the wire is
//! described here from the public protocol documentation, and nothing is copied from another
//! project.
//!
//! # The split
//!
//! - **The pure core** (always compiled) is a set of functions from values to values:
//!   [`bplist`] reads and writes binary property lists, [`frame`] frames Companion Link
//!   messages, [`companion`] encodes and decodes control messages, [`airplay`] builds AirPlay
//!   requests and reads their replies, [`discovery`] names the mDNS service types and reads TXT
//!   records, [`endpoint`] decides which network locations are safe, [`pairing`] validates the
//!   vault handle of a pairing credential, [`schema`] owns the Totem vocabulary, and [`codec`]
//!   reduces all of it into [`ThingDelta`](totem_adapter_sdk::pure::ThingDelta)s and plans
//!   commands. Nothing in those modules opens a socket, reads a clock, takes a lock or spawns a
//!   task, which is what `tests/boundary_rules.rs` enforces.
//! - **The shell** ([`host`], feature `host`) performs the calls the core planned, polls, mounts
//!   things and emits facts.
//!
//! ```text
//!   mDNS / config ──► endpoint validation ──► plan_poll ──► HTTP / TCP ──► reply bytes
//!                                                                            │
//!   reply bytes ──► airplay / companion decode ──► AppleTvInput ──► AppleTvCodec ──► ThingDelta
//!   bus ──► media_player@1 / appletv.remote@1 request ──► plan_*_command ──► PlannedCall ──► I/O
//! ```
//!
//! # Totem vocabulary
//!
//! | Tag | Role |
//! | --- | --- |
//! | `media_player@1` | normalized player state and control, shared with `totem-adapter-media` |
//! | `appletv.remote@1` | remote key presses, application launch and power |
//! | `appletv.status@1` | this adapter's own health, as counts and booleans |
//!
//! `media_player@1` is **not** redeclared here: [`schema::media_player_json_schema`] returns the
//! descriptor `totem-adapter-media` owns, because the core refuses a second registration of one
//! schema name that disagrees with the first.
//!
//! # What is deliberately not here
//!
//! Pairing — the SRP exchange, the derived keys and the encrypted session that follows — is not
//! implemented. This adapter consumes a credential that was established out of band and sealed in
//! `totem-adapter-vault`, reaches it only through its handle, and refuses to actuate a device that
//! has not reported itself paired. See [`pairing`].
//!
//! The numeric frame-type bytes and the message identifier words this adapter writes are its own
//! documented convention, grouped in [`companion::WireIds`] so a deployment can align them with a
//! device without touching any logic. A payload naming a message this adapter does not speak is
//! refused rather than guessed at.
//!
//! # Safety
//!
//! - Titles, artists, application names and device names are written by whoever controls the
//!   device. They are bounded and stripped of control and bidirectional-override characters before
//!   they reach a payload, and every fact this adapter emits carries
//!   `Origin::ExternalUntrusted`.
//! - Every request URL and socket address is built from a host the pure [`endpoint`] module
//!   validated: loopback or RFC 1918 for IPv4, `::1` or `fc00::/7` for IPv6, a single-label name
//!   or a `.local` / `.lan` / `.home.arpa` / `.localdomain` suffix otherwise. Link-local addresses
//!   and the well-known metadata hostnames are refused.
//! - No credential is ever held by this crate: configuration names a vault handle, the manifest
//!   declares it as an opaque secret, and the host injects the bytes.
//!
//! # Example
//!
//! ```
//! use totem_adapter_appletv::bplist::{self, Value};
//! use totem_adapter_appletv::companion::{CompanionFrame, CompanionMessage, RemoteKey, WireIds};
//!
//! // A control message is a value before it is a byte.
//! let ids = WireIds::default();
//! let frame = CompanionFrame::control(
//!     &ids,
//!     1,
//!     CompanionMessage::RemoteKey { key: RemoteKey::Home },
//! );
//! let bytes = frame.encode(&ids)?;
//! assert_eq!(bytes[0], ids.frame_type_control);
//! assert_eq!(CompanionFrame::decode(&ids, bytes[0], &bytes[4..])?, frame);
//!
//! // And a property list round-trips through the same pure codec.
//! let document = Value::dict([("key", Value::string("home"))]);
//! assert_eq!(bplist::decode(&bplist::encode(&document)?)?, document);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod airplay;
pub mod bplist;
pub mod codec;
pub mod companion;
pub mod discovery;
pub mod endpoint;
pub mod frame;
pub mod pairing;
pub mod schema;

#[cfg(feature = "host")]
pub mod host;

pub use airplay::{
    parse_info, parse_scrub_response, parse_status, AirPlayError, AirPlayInfo, AirPlayMethod,
    AirPlayRequest, ScrubPosition, BINARY_PLIST_CONTENT_TYPE, INFO_PATH, MAX_INFO_BYTES,
    MAX_POSITION_SECONDS, MAX_RATE, PARAMETERS_CONTENT_TYPE, PLAY_PATH, RATE_PATH, SCRUB_PATH,
    SESSION_HEADER, STOP_PATH, USER_AGENT,
};
pub use bplist::{
    decode as decode_bplist, encode as encode_bplist, BplistError, Value, BPLIST_MAGIC,
    MAX_BLOB_BYTES, MAX_CONTAINER_ITEMS, MAX_DEPTH, MAX_DOCUMENT_BYTES, MAX_OBJECTS,
};
pub use codec::{
    accepted_schemas, device_id_of, device_key, device_payload, device_schemas,
    input_from_companion, input_from_frame, input_from_info, input_from_scrub, plan_media_command,
    plan_poll, plan_remote_command, require_device, status_key, status_payload, status_schemas,
    AppleTvCodec, AppleTvInput, AppleTvState, DeviceState, NowPlayingUpdate, PlanContext,
    PlannedCall, PowerState, RemoteCommand, DEVICE_KEY_PREFIX, MAX_DEVICES, STATUS_KEY,
};
pub use companion::{
    CompanionError, CompanionFrame, CompanionMessage, RemoteKey, WireIds, KEY_IDENTIFIER,
    KEY_PAYLOAD, KEY_TRANSACTION,
};
pub use discovery::{
    airplay_txt, device_id_from_txt, is_apple_tv, mdns_query, parse_txt_entry, parse_txt_records,
    AirPlayTxt, DiscoveryError, DiscoveryFingerprints, AIRPLAY_SERVICE, COMPANION_LINK_SERVICE,
    FINGERPRINTS, MDNS_MULTICAST_HOST, MDNS_PORT, MDNS_SERVICE_TYPES, MEDIA_REMOTE_TV_SERVICE,
};
pub use endpoint::{
    airplay_url, companion_address, host_literal, is_lan_host, parse_ipv4, validate_bundle_id,
    validate_device_id, validate_host, validate_http_uri, validate_path, validate_port,
    EndpointError, ALLOWED_NAME_SUFFIXES, DEFAULT_AIRPLAY_PORT, DEFAULT_COMPANION_PORT,
    DEFAULT_DEVICE_CIDRS, DEFAULT_MEDIA_REMOTE_PORT, MAX_BUNDLE_ID_CHARS, MAX_DEVICE_ID_CHARS,
    MAX_HOST_CHARS, MAX_PATH_CHARS, MAX_URI_BYTES,
};
pub use frame::{
    decode_frame, decode_frames, encode_frame, Frame, FrameError, FRAME_HEADER_LEN, MAX_FRAMES,
    MAX_FRAME_PAYLOAD,
};
pub use pairing::{PairingError, PairingHandle, PairingState, MAX_HANDLE_BYTES};
pub use schema::{
    all_json_schemas, media_player_json_schema, remote_json_schema, status_json_schema,
    MAX_TEXT_CHARS, MEDIA_PLAYER_SCHEMA_TAG, REMOTE_SCHEMA_TAG, STATUS_SCHEMA_TAG,
};

#[cfg(feature = "host")]
pub use host::{
    appletv_schemas, build_appletv_adapter, media_player_schema, media_player_schema_name,
    remote_schema, remote_schema_name, status_schema, status_schema_name, AppleTvAdapter,
    AppleTvConfig, AppleTvEndpoint, DEFAULT_COMPANION_READ_WINDOW, DEFAULT_NAME,
    DEFAULT_OWNED_PREFIX, DEFAULT_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT, DEFAULT_SESSION_ID,
    MAX_COMPANION_BYTES, MAX_RESPONSE_BYTES, MIN_POLL_INTERVAL,
};
