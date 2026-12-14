//! `totem-adapter-tv`: a clean-room, local-first adapter for smart televisions.
//!
//! Four protocol families cover almost every television in a living room, and this adapter speaks
//! all four **on the local network, with no cloud and no vendor SDK**: LG webOS over its SSAP
//! WebSocket, Samsung Tizen over its remote-control WebSocket, Sony Bravia over local JSON-RPC,
//! and Roku over the External Control Protocol. A television that is off is woken with a
//! Wake-on-LAN magic packet, which is the one thing none of the four protocols can do for itself.
//!
//! Every byte on the wire is described here from the vendors' own published interfaces and the
//! public protocol specifications.
//!
//! # The split
//!
//! - **The pure core** (always compiled) is a set of functions from values to values:
//!   [`endpoint`] decides which network locations are safe, [`wol`] builds the magic packet,
//!   [`webos`], [`tizen`], [`bravia`] and [`roku`] encode and decode one dialect each, [`xml`]
//!   reads the documents Roku returns, [`discovery`] owns the mDNS and SSDP fingerprints,
//!   [`dialect`] names the four families, [`schema`] owns the Totem vocabulary, and [`codec`]
//!   reduces all of it into [`ThingDelta`](totem_adapter_sdk::pure::ThingDelta)s and plans
//!   commands. Nothing in those modules opens a socket, reads a clock, takes a lock or spawns a
//!   task, which is what `tests/boundary_rules.rs` enforces.
//! - **The shell** ([`host`], feature `host`) performs the calls the core planned, holds the
//!   WebSocket channels, sends the magic packets, polls, mounts things and emits facts.
//!
//! ```text
//!   config ──► endpoint validation ──► TvCall plan ──► HTTP / WS / UDP ──► reply
//!                                                                            │
//!   reply ──► dialect parse ──► TvUpdate ──► TvCodec ──► ThingDelta ──► bus
//! ```
//!
//! # Totem vocabulary
//!
//! | Tag | Role |
//! | --- | --- |
//! | `media_player@1` | normalized player state and control, shared with `totem-adapter-media` |
//! | `tv@1` | power, active input and remote-key state, in the shape the HomeKit Bridge projects to `Television` (`D8`) and `Input Source` (`D9`) |
//! | `tv.request@1` | the writes the Bridge sends back, plus the verbs `tv@1` has no word for |
//! | `tv.status@1` | this adapter's own health, as counts and booleans |
//!
//! `media_player@1` is **not** redeclared here: [`schema::media_player_json_schema`] returns the
//! descriptor `totem-adapter-media` owns, because the core refuses a second registration of one
//! schema name that disagrees with the first. `tv@1` is likewise the descriptor
//! `totem-adapter-homekit-controller` already registers, reproduced field for field.
//!
//! # What each dialect can honestly answer
//!
//! The four families disagree about what a television will tell you, and this adapter never invents
//! a field a dialect did not report:
//!
//! | | webOS | Tizen | Bravia | Roku |
//! | --- | --- | --- | --- |
//! | power state | no | no | yes | yes |
//! | absolute volume | yes | no | yes | no |
//! | mute flag | yes | no | yes | no |
//! | inputs or applications | yes | no | yes | yes |
//! | media transport state | no | no | no | yes |
//! | power on | magic packet only | magic packet or key | magic packet and JSON-RPC | magic packet only |
//!
//! A Samsung Tizen remote channel is write-only, so a Tizen television is *configured* rather than
//! *observed*: its thing publishes the name the household gave it and nothing else. A request a
//! dialect cannot express is **refused** rather than approximated — unmuting on a protocol that
//! can only toggle would mute a television that was already unmuted.
//!
//! # Safety
//!
//! - Application names, input labels and device names are written by whoever controls the
//!   television. They are bounded and stripped of control and bidirectional-override characters
//!   before they reach a payload, and every fact this adapter emits carries
//!   `Origin::ExternalUntrusted`.
//! - Every request URL, WebSocket target and UDP destination is built from a host the pure
//!   [`endpoint`] module validated: loopback or RFC 1918 for IPv4, `::1` or `fc00::/7` for IPv6, a
//!   single-label name or a `.local` / `.lan` / `.home.arpa` / `.localdomain` suffix otherwise.
//!   Link-local addresses and the well-known metadata hostnames are refused.
//! - No pairing credential ever becomes a pure value or a bus fact. A webOS client key, a Tizen
//!   token and a Sony pre-shared key live in the vault; the pure planner emits a query *without*
//!   the token and headers *without* the key, and the shell adds both.
//!
//! # Example
//!
//! ```
//! use totem_adapter_tv::codec::{self, TvCodec, TvCodecState, TvUpdate};
//! use totem_adapter_tv::dialect::TvDialect;
//! use totem_adapter_sdk::pure::PureReducer;
//!
//! // One recorded reply, replayed through the same function a live television would feed.
//! let reply = r#"{"id":"1","type":"response","payload":{"volume":20,"muted":false,"maxVolume":100}}"#;
//! let message = totem_adapter_tv::webos::parse_message(reply)?;
//! let payload = match &message {
//!     totem_adapter_tv::webos::WebosMessage::Response { payload, .. } => payload,
//!     other => panic!("unexpected message: {other:?}"),
//! };
//!
//! let codec = TvCodec::new();
//! let (state, _deltas) = codec.step(
//!     &TvCodecState::default(),
//!     TvUpdate::Configured {
//!         id: "living-room".to_owned(),
//!         dialect: TvDialect::Webos,
//!         name: Some("Living Room".to_owned()),
//!         mac: None,
//!         secure: false,
//!     },
//! );
//! let mut state = state;
//! for update in codec::updates_from_webos_response("living-room", totem_adapter_tv::webos::URI_VOLUME, payload) {
//!     let (next, _deltas) = codec.step(&state, update);
//!     state = next;
//! }
//!
//! assert_eq!(codec::player_payload(&state.tvs["living-room"])["volume"], 0.2);
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod bravia;
pub mod codec;
pub mod dialect;
pub mod discovery;
pub mod endpoint;
pub mod roku;
pub mod schema;
pub mod tizen;
pub mod vidaa;
pub mod webos;
pub mod wol;
pub mod xml;

#[cfg(feature = "host")]
pub mod host;

pub use bravia::{
    content_list as bravia_content_list, get_content_count, get_content_list, get_power_status,
    get_system_information, get_volume_information, parse_response as parse_bravia_response,
    power_on as bravia_power_on, set_audio_mute, set_audio_volume, set_play_content,
    set_power_status, system_information, validate_content_uri, validate_method, validate_psk,
    volume_information as bravia_volume_information, BraviaCall, BraviaInput, BraviaResponse,
    BraviaSystem, BraviaVolume, AUDIO_PATH, AV_CONTENT_PATH, EXT_INPUT_HDMI, EXT_INPUT_SCHEME,
    JSON_RPC_VERSION, KNOWN_METHODS as BRAVIA_METHODS, MAX_CONTENT_COUNT, MAX_CONTENT_URI_BYTES,
    MAX_PSK_BYTES, MAX_RESPONSE_BYTES as BRAVIA_MAX_RESPONSE_BYTES, PSK_HEADER, SYSTEM_PATH,
};
pub use codec::{
    fraction_to_percent, identifier_for, optimistic_updates, percent_to_fraction, plan_intent,
    plan_media_command, plan_tv_request, playback_from_roku, player_payload, resolve_app,
    resolve_source, roku_key_for, snapshot_calls, source_from_bravia, source_from_roku,
    source_from_webos, source_payload, status_key, status_payload, tizen_key_for, tv_id_of, tv_ids,
    tv_key, tv_payload, tv_schemas, updates_from_bravia_result, updates_from_roku_active_app,
    updates_from_roku_apps, updates_from_roku_device_info, updates_from_roku_media_player,
    updates_from_webos_response, validate_tv_id, InputDeviceType, InputSourceType, RemoteKey,
    RemoteKeyValue, TvApp, TvCall, TvCodec, TvCodecState, TvIntent, TvRequest, TvSource, TvState,
    TvUpdate, WireMethod, INPUT_DEVICE_TYPE_WORDS, INPUT_SOURCE_TYPE_WORDS, MAX_APPS, MAX_SOURCES,
    MAX_TVS, MAX_TV_ID_BYTES, MAX_VOLUME_PERCENT, MAX_VOLUME_STEPS, STATUS_KEY, TV_KEY_PREFIX,
};
pub use dialect::TvDialect;
pub use discovery::{
    announcement_location, classify, classify_mdns_service, is_vendor_service_type,
    m_search_request, mdns_service_types, normalize_service_type,
    parse_response as parse_ssdp_response, ssdp_search_targets, DiscoveryFingerprint,
    SsdpAnnouncement, DEFAULT_MX_SECONDS, FINGERPRINTS, MAX_HEADER_BYTES, MAX_HEADER_VALUE_BYTES,
    MAX_MX_SECONDS, SSDP_MULTICAST_HOST, SSDP_MULTICAST_PORT,
};
pub use endpoint::{
    bracket, encode_query_value, http_url, http_url_with_query, is_lan_host, is_wol_destination,
    parse_location, query_pair, validate_host, validate_path, validate_port, validate_query,
    validate_wol_destination, ws_url, ws_url_with_query, TvLocation, ALLOWED_NAME_SUFFIXES,
    DEFAULT_BRAVIA_PORT, DEFAULT_ROKU_PORT, DEFAULT_TIZEN_PORT, DEFAULT_TIZEN_SECURE_PORT,
    DEFAULT_WEBOS_PORT, DEFAULT_WEBOS_SECURE_PORT, LIMITED_BROADCAST_HOST, MAX_HOST_BYTES,
    MAX_LABEL_BYTES, MAX_QUERY_BYTES, MAX_URI_BYTES, REFUSED_HOST_NAMES,
};
pub use roku::{
    active_app, apps, device_info, key_down, key_up, keypress, launch, media_player,
    parse_active_app, parse_apps, parse_device_info, parse_media_player, repeated_keypress,
    validate_app_id as validate_roku_app_id, validate_content_id, RokuApp, RokuCall,
    RokuDeviceInfo, RokuKey, RokuMediaPlayer, RokuMethod, RokuPlayerState, RokuPowerMode,
    ACTIVE_APP_PATH, APPS_PATH, DEVICE_INFO_PATH, MAX_CONTENT_ID_BYTES, MAX_KEY_REPEATS,
    MAX_RESPONSE_BYTES as ROKU_MAX_RESPONSE_BYTES, MEDIA_PLAYER_PATH,
};
pub use schema::{
    all_json_schemas, media_player_json_schema, status_json_schema, tv_json_schema,
    tv_request_json_schema, MAX_REMOTE_KEY, MAX_TEXT_CHARS, MEDIA_PLAYER_SCHEMA_TAG,
    STATUS_SCHEMA_TAG, TV_REQUEST_SCHEMA_TAG, TV_SCHEMA_TAG,
};
pub use vidaa::{
    client_id as vidaa_client_id, dynamic_credentials as vidaa_credentials,
    message_kind as vidaa_message_kind, static_credentials as vidaa_static_credentials,
    token_credentials as vidaa_token_credentials, Credentials as VidaaCredentials,
    MessageKind as VidaaMessageKind, Pairing as VidaaPairing, DEFAULT_PORT as VIDAA_DEFAULT_PORT,
};
pub use tizen::{
    base64_encode, connect_query, encode_remote_name, key_down_frame, key_frame, key_up_frame,
    parse_message as parse_tizen_message, repeated_key_frames, validate_token, TizenKey,
    TizenMessage, DEFAULT_REMOTE_NAME, MAX_FRAME_BYTES as TIZEN_MAX_FRAME_BYTES,
    MAX_KEY_REPEATS as TIZEN_MAX_KEY_REPEATS, MAX_REMOTE_NAME_BYTES, MAX_TOKEN_BYTES,
    REMOTE_CONTROL_PATH,
};
pub use webos::{
    apps_from_payload, clean_toast, foreground_app_from_payload, get_volume_frame,
    inputs_from_payload, launch_frame, muted_from_payload, parse_message as parse_webos_message,
    register_frame, request_frame, set_mute_frame, set_volume_frame, subscribe_frame,
    switch_input_frame, toast_frame, turn_off_frame, unsubscribe_frame, validate_app_id,
    validate_client_key, validate_frame_id, validate_input_id, validate_uri, volume_from_payload,
    WebosApp, WebosInput, WebosMessage, WebosVolume, KNOWN_URIS, MAX_APP_ID_BYTES,
    MAX_CLIENT_KEY_BYTES, MAX_FRAME_BYTES as WEBOS_MAX_FRAME_BYTES, MAX_INPUT_ID_BYTES,
    MAX_TOAST_CHARS, REGISTER_ID, SSAP_PATH, URI_FOREGROUND_APP, URI_GET_APPS, URI_INPUT_LIST,
    URI_LAUNCH, URI_MEDIA_FAST_FORWARD, URI_MEDIA_PAUSE, URI_MEDIA_PLAY, URI_MEDIA_REWIND,
    URI_MEDIA_STOP, URI_SWITCH_INPUT, URI_TOAST, URI_TURN_OFF, URI_VOLUME,
};
pub use wol::{
    magic_packet, parse_mac, parse_magic_packet, MacAddress, MAC_REPEATS, MAGIC_PACKET_LEN,
    MAX_MAC_TEXT_BYTES, SYNC_BYTES,
};
pub use xml::{escape_attribute, escape_text, parse as parse_xml, unescape, Element};

#[cfg(feature = "host")]
pub use host::{
    build_tv_adapter, media_player_schema, media_player_schema_name, status_schema,
    status_schema_name, tv_request_schema, tv_request_schema_name, tv_schema, tv_schema_name,
    tv_schemas as host_tv_schemas, TvAdapter, TvConfig, TvEndpoint, DEFAULT_BROADCAST_PORT,
    DEFAULT_DEVICE_CIDRS, DEFAULT_NAME, DEFAULT_OWNED_PREFIX, DEFAULT_POLL_INTERVAL,
    DEFAULT_REQUEST_TIMEOUT, MAX_RESPONSE_BYTES, MIN_POLL_INTERVAL,
};
