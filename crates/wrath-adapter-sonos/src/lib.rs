//! `wrath-adapter-sonos`: a clean-room, local-first adapter for Sonos speakers.
//!
//! A Sonos household is reached entirely on the local network: UPnP over HTTP on port 1400, SSDP
//! for discovery, and GENA `NOTIFY` pushes for state changes. There is no cloud in this adapter
//! and no vendor SDK — every byte on the wire is described here from the public UPnP
//! specifications.
//!
//! # The split
//!
//! - **The pure core** (always compiled) is a set of functions from values to values:
//!   [`xml`] reads the documents, [`soap`] builds and parses control messages, [`gena`] decodes
//!   event notifications, [`topology`] reads zone groups, [`ssdp`] reads discovery
//!   announcements, [`endpoint`] decides which network locations are safe, [`schema`] owns the
//!   Wrath vocabulary, and [`codec`] reduces all of it into [`ThingDelta`](wrath_adapter_sdk::pure::ThingDelta)s
//!   and plans commands. Nothing in those modules opens a socket, reads a clock, takes a lock or
//!   spawns a task, which is what `tests/boundary_rules.rs` enforces.
//! - **The shell** ([`host`], feature `host`) performs the calls the core planned, serves the
//!   GENA callback listener, polls, mounts things and emits facts.
//!
//! ```text
//!   SSDP / config ──► endpoint validation ──► SoapCall plan ──► HTTP POST ──► SoapOutcome
//!                                                                          │
//!   GENA NOTIFY ──► gena::decode_notify ──► SonosInput ──► SonosCodec ──► ThingDelta ──► bus
//!   poll replies ──► codec::inputs_from_outcome ──┘
//! ```
//!
//! # Wrath vocabulary
//!
//! | Tag | Role |
//! | --- | --- |
//! | `media_player@1` | normalized player state and control, shared with `wrath-adapter-media` |
//! | `media.announce@1` | TTS, doorbell chime and intercom announcements — **`SafetyClass::Critical`** |
//! | `speaker.group@1` | zone-group membership and coordinator |
//! | `name@1` | the speaker's room or the rooms in a group |
//! | `sonos.control@1` | seek, join/leave group, play a URI |
//! | `sonos.status@1` | this adapter's own health, as counts and booleans |
//!
//! `media_player@1` is **not** redeclared here: [`schema::media_player_json_schema`] returns the
//! descriptor `wrath-adapter-media` owns, because the core refuses a second registration of one
//! schema name that disagrees with the first.
//!
//! # Announcements
//!
//! An announcement snapshots what a speaker was doing, unmutes it at the chime volume, plays the
//! announcement URI, holds for the requested duration and then restores the previous URI, volume,
//! mute and transport state. The whole sequence is planned by the pure core
//! ([`codec::plan_announcement`], [`codec::play_calls`], [`codec::restore_calls`]); the shell only
//! performs it and waits.
//!
//! # Safety
//!
//! - Track titles, artists and room names are written by whoever controls the speaker. They are
//!   bounded and stripped of control and bidirectional-override characters before they reach a
//!   payload, and every fact this adapter emits carries `Origin::ExternalUntrusted`.
//! - Every request URL is built from a host the pure [`endpoint`] module validated: loopback or
//!   RFC 1918 for IPv4, `::1` or `fc00::/7` for IPv6, a single-label name or a `.local` / `.lan` /
//!   `.home.arpa` / `.localdomain` suffix otherwise. Link-local addresses and the well-known
//!   metadata hostnames are refused.
//! - `media.announce@1` is [`SafetyClass::Critical`](wrath_adapter_sdk::wrath_core::SafetyClass::Critical):
//!   an announcement interrupts playback and can sound like a doorbell, so a speaker that must be
//!   able to announce has to be pinned by the host.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_sonos::{codec, soap};
//! use wrath_adapter_sonos::codec::{SonosCodec, SonosInput, SonosState};
//! use wrath_adapter_sdk::pure::PureReducer;
//!
//! // One recorded reply, replayed through the same function a live speaker would feed.
//! let reply = soap::parse_response_for_status(
//!     "GetVolume",
//!     200,
//!     br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
//!         <u:GetVolumeResponse xmlns:u="urn:schemas-upnp-org:service:RenderingControl:1">
//!           <CurrentVolume>42</CurrentVolume>
//!         </u:GetVolumeResponse></s:Body></s:Envelope>"#,
//! )?;
//!
//! let inputs = codec::inputs_from_outcome("RINCON_A", "GetVolume", &reply)?;
//! let (state, deltas) = SonosCodec::new().step(&SonosState::default(), inputs[0].clone());
//!
//! assert_eq!(state.speakers["RINCON_A"].volume, Some(42));
//! assert!(deltas.iter().any(|delta| delta.key().as_str() == "speakers/RINCON_A"));
//! # Ok::<(), wrath_adapter_sdk::pure::AlgebraError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod codec;
pub mod endpoint;
pub mod gena;
pub mod schema;
pub mod soap;
pub mod ssdp;
pub mod topology;
pub mod xml;

#[cfg(feature = "host")]
pub mod host;

pub use codec::{
    announce_payload, announcement_finished_input, announcement_started_input, fraction_to_volume,
    group_key, group_payload, group_schemas, inputs_from_notify, inputs_from_outcome,
    plan_announcement, plan_control, plan_media_command, play_calls, playback_from_transport_word,
    restore_calls, snapshot_calls, snapshot_from_replies, snapshot_of, source_from_uri,
    speaker_id_of, speaker_ids, speaker_key, speaker_payload, speaker_schemas, status_key,
    status_payload, status_schemas, track_metadata_fields, validate_play_uri, validate_seek_target,
    validate_speaker_id, volume_to_fraction, AnnounceCommand, AnnounceKind, Announcement,
    AnnouncementPlan, ControlAction, ControlCommand, PlaybackSnapshot, SonosCodec, SonosInput,
    SonosState, SpeakerState, DEFAULT_ANNOUNCE_MS, DEFAULT_ANNOUNCE_VOLUME, GROUP_KEY_PREFIX,
    MAX_ANNOUNCE_MS, MAX_SPEAKERS, MAX_VOLUME_PERCENT, MIN_ANNOUNCE_MS, PLAY_URI_SCHEMES,
    SPEAKER_KEY_PREFIX, STATUS_KEY,
};
pub use endpoint::{
    control_url, is_lan_host, parse_location, validate_host, validate_http_uri, validate_path,
    validate_port, SpeakerLocation, ALLOWED_NAME_SUFFIXES, DEFAULT_SONOS_PORT, MAX_URI_BYTES,
};
pub use gena::{
    decode_last_change, decode_notify, parse_notify_headers, parse_subscribe_response,
    subscribe_headers, unsubscribe_headers, validate_sid, ChangedVariable, LastChange,
    NotifyHeaders, Subscription, DEFAULT_SUBSCRIPTION_TIMEOUT_SECS, NTS_PROP_CHANGE, NT_EVENT,
};
pub use schema::{
    all_json_schemas, announce_json_schema, control_json_schema, group_json_schema,
    media_player_json_schema, status_json_schema, ANNOUNCE_SCHEMA_TAG, CONTROL_SCHEMA_TAG,
    GROUP_SCHEMA_TAG, MEDIA_PLAYER_SCHEMA_TAG, STATUS_SCHEMA_TAG,
};
pub use soap::{
    bool_word, mute_flag, parse_bool_word, parse_response, parse_response_for_status,
    parse_volume_word, position_info, transport_info, volume_percent, zone_group_state,
    PositionInfo, SoapCall, SoapOutcome, SoapService, TransportInfo, AV_TRANSPORT_CONTROL_PATH,
    AV_TRANSPORT_EVENT_PATH, AV_TRANSPORT_URN, MASTER_CHANNEL, RENDERING_CONTROL_CONTROL_PATH,
    RENDERING_CONTROL_EVENT_PATH, RENDERING_CONTROL_URN, ZONE_GROUP_TOPOLOGY_CONTROL_PATH,
    ZONE_GROUP_TOPOLOGY_EVENT_PATH, ZONE_GROUP_TOPOLOGY_URN,
};
pub use ssdp::{
    is_zone_player, m_search_request, parse_response as parse_ssdp_response, DiscoveryFingerprints,
    SsdpAnnouncement, FINGERPRINTS, MDNS_SERVICE_TYPES, SONOS_SERVER_PREFIX, SONOS_USN_PREFIX,
    SSDP_MULTICAST_HOST, SSDP_MULTICAST_PORT, ZONE_PLAYER_DEVICE_URN,
};
pub use topology::{
    coordinator_of, group_of, is_grouped, member_ids, parse_zone_group_state, ZoneGroup, ZoneMember,
};
pub use xml::{escape_attribute, escape_text, parse as parse_xml, Element};

#[cfg(feature = "host")]
pub use host::{
    announce_schema, announce_schema_name, build_sonos_adapter, control_schema,
    control_schema_name, event_location, group_schema, group_schema_name, known_groups,
    media_player_schema, media_player_schema_name, sonos_schemas, status_schema,
    status_schema_name, SonosAdapter, SonosConfig, SpeakerEndpoint, CALLBACK_PATH,
    DEFAULT_DEVICE_CIDRS, DEFAULT_NAME, DEFAULT_OWNED_PREFIX, DEFAULT_POLL_INTERVAL,
    DEFAULT_REQUEST_TIMEOUT, MAX_NOTIFY_BYTES, MAX_RESPONSE_BYTES, MIN_POLL_INTERVAL,
};
