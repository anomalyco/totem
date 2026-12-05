//! `totem-adapter-frigate`: a clean-room, local-first adapter for a Frigate NVR and for Reolink
//! cameras and NVR channels.
//!
//! One instance addresses one source:
//!
//! - **Frigate NVR** — polled over its local HTTP API (`/api/config`, `/api/stats`,
//!   `/api/events`) and optionally fed its MQTT topics (`frigate/events`,
//!   `frigate/<camera>/motion`, `frigate/<camera>/<label>` and
//!   `frigate/<camera>/status/<role>`).
//! - **Reolink** — polled over its local CGI JSON API (`/cgi-bin/api.cgi`: `Login`,
//!   `GetDevInfo`, `GetEvents`, `GetMdState`, `GetAiState`, and `Snap` as metadata only).
//!
//! Everything happens on the LAN. There is no cloud account, no vendor API key and no outbound
//! request beyond the device's own address.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`wire`], [`net_policy`], [`http`], [`frigate`], [`reolink`],
//!   [`credential`], [`pure_codec`], [`discovery`], always compiled) is a total function from
//!   values to values. It frames and parses every byte the source sends, decides which paths
//!   exist, which schemas a Thing publishes and what each input means, and encodes the requests
//!   that go back out. It has no socket, no clock, no lock, no random source and no way to abort
//!   the process, so a recorded session replays to exactly the same facts. Time enters only as
//!   an `at_ms` value on each input, and secrets never enter at all.
//! - **The shell** ([`transport`], [`adapter`]) supplies everything a value cannot: the socket,
//!   the timeouts, the LAN check, the credential header or session token, Thing mounting and fact
//!   emission. It holds no second copy of the model and never interprets a document itself.
//!
//! `tests/boundary_rules.rs` enforces that split textually, so an effect cannot quietly move
//! into the core and a second decoder cannot appear in the shell.
//!
//! # Totem surface
//!
//! | Path | Schemas | Meaning |
//! | --- | --- | --- |
//! | `<prefix>/source` | `availability@1` | whether this adapter's source is answering |
//! | `<prefix>/cameras/<camera>` | `motion@1`, `detection@1`, `doorbell.ring@1`, `camera.snapshot@1` | one camera |
//!
//! Four of those five schemas are owned by `totem-adapter-camera` and are reused by delegation,
//! so their descriptors cannot drift; `camera.snapshot@1` is new here. This adapter is
//! **read-only**: it accepts no Request, exposes no actuator and never carries video or an
//! image. See [`schemas`].
//!
//! # Privacy
//!
//! A camera event is private-class by convention, and this adapter is deliberately narrower
//! than the sources it reads:
//!
//! - Frigate's `sub_label` (a recognised person's name), `recognized_license_plate`, face
//!   attributes and Reolink's `face` alarm class are **not parsed into anything publishable**.
//!   A detection carries a class, a confidence, an optional box and an optional zone — nothing
//!   that identifies a person or a vehicle.
//! - A snapshot is published as a credential-free *location*: a relative path plus query pairs
//!   that may never name a token, a password or a user. Invariant 10 says a stored event must
//!   not be a key, and a snapshot URL with a session token in it would be exactly that.
//! - Whether `detection@1` and `doorbell.ring@1` are kept in history is the hub's one rule
//!   ([`FrigateAdapterConfig::with_event_history`]). Live only, the default, registers them
//!   `ephemeral`, which the core enforces: no `Storage` and no `Agent` subscriber can receive
//!   them, whatever the grants say.
//!
//! # Credentials
//!
//! A credential is an opaque `secret://` handle resolved through `totem-adapter-vault`, or a
//! direct value for tests. Frigate takes a bearer token (see its authentication documentation
//! for how to obtain one); Reolink takes a username and password, which the shell exchanges for
//! a session token once and renews before its lease ends. The secret is never logged, never
//! emitted and never handed to the pure core.
//!
//! # Cleartext HTTP only
//!
//! The transport speaks `http` and nothing else. Frigate's own API is plain HTTP on port 5000
//! (unauthenticated, internal) and Reolink cameras serve plain HTTP on port 80; both are LAN
//! addresses. A deployment that terminates TLS in front of either must expose a local cleartext
//! listener for this adapter. This is a documented limitation rather than a silent fallback:
//! implementing TLS here would need certificate pinning, which is a separate decision.
//!
//! # Discovery
//!
//! [`discovery`] ships three declarative fingerprints, **all of them unverified hints**: neither
//! vendor documents an mDNS or SSDP announcement, and Reolink's authoritative fingerprint is
//! ONVIF WS-Discovery, which no catalog rule can express. An operator configures the address
//! with [`FrigateAdapterConfig::with_frigate`] or [`FrigateAdapterConfig::with_reolink`].
//!
//! # Sources
//!
//! Nothing here is copied from another project. Behaviour was modelled from public
//! documentation and public reverse-engineering write-ups, cited in each module:
//!
//! - Frigate MQTT topics and the `frigate/events` payload:
//!   <https://docs.frigate.video/integrations/mqtt/>
//! - Frigate's HTTP API: <https://docs.frigate.video/integrations/api/frigate-http-api>
//! - Frigate authentication, ports and bearer tokens:
//!   <https://docs.frigate.video/configuration/authentication>
//! - Frigate's tracked objects: <https://docs.frigate.video/configuration/objects>
//! - Reolink's CGI command envelope, `GetDevInfo`, `GetMdState` and `GetAiState`:
//!   <https://github.com/fwestenberg/reolink> and
//!   <https://github.com/fwestenberg/reolink_dev/issues/86>
//! - Reolink's `Login` token and `GetEvents` visitor (doorbell) state:
//!   <https://xprs.dev/firmware/models/reolink-d340w/docs/device-capabilities.md> and
//!   <https://domoticx.net/docs/reolink-videodoorbell/>
//! - Reolink's response envelope: <https://deepwiki.com/starkillerOG/reolink_aio/4.1-httphttps-api>
//!
//! # Example
//!
//! ```
//! use totem_adapter_frigate::pure_codec::{FrigateEffect, FrigateInput, FrigatePolicy, FrigateReducer};
//!
//! // No socket, no clock, no credential: values in, values out.
//! let mut reducer = FrigateReducer::new(FrigatePolicy::new("/frigate"));
//! let effects = reducer.reduce(FrigateInput::FrigateConfigBody {
//!     body: br#"{"cameras":{"front_door":{"detect":{"width":1280,"height":720}}}}"#.to_vec(),
//!     at_ms: 1_700_000_000_000,
//! });
//!
//! // The configuration named one camera, so one Thing is mounted for it.
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     FrigateEffect::MountThing { path, .. } if path == "/frigate/cameras/front-door"
//! )));
//!
//! // And its snapshot location is published without a host, a token or a query string.
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     FrigateEffect::EmitFact { .. }
//! )));
//! ```

#![forbid(unsafe_code)]

pub mod adapter;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing
    )
)]
pub mod credential;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing
    )
)]
pub mod discovery;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing
    )
)]
pub mod frigate;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing
    )
)]
pub mod http;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing
    )
)]
pub mod net_policy;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing
    )
)]
pub mod pure_codec;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing
    )
)]
pub mod reolink;
pub mod schemas;
pub mod transport;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing
    )
)]
pub mod wire;

pub use crate::adapter::{
    FrigateAdapter, FrigateAdapterConfig, MqttInbound, DEFAULT_ADAPTER_NAME,
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_LOCAL_CIDRS, DEFAULT_OWNED_PREFIX, DEFAULT_POLL_INTERVAL,
    DEFAULT_REQUEST_TIMEOUT, DEFAULT_STARTUP_WAIT, MIN_POLL_INTERVAL, MQTT_BACKLOG,
};
pub use crate::credential::{CredentialKind, ResolvedSecret};
pub use crate::discovery::{
    frigate_discovery_rules, frigate_discovery_rules_json, FrigateDiscoveryRule,
    FRIGATE_ADAPTER_ID, FRIGATE_AUTHENTICATED_PORT, FRIGATE_DISPLAY_NAME,
    FRIGATE_INTERNAL_PORT, FRIGATE_MDNS_INSTANCE_PREFIX, FRIGATE_MDNS_RULE_NAME,
    FRIGATE_MDNS_SERVICE_TYPE, REOLINK_DISPLAY_NAME, REOLINK_HTTP_PORT, REOLINK_MDNS_RULE_NAME,
    REOLINK_MDNS_SERVICE_TYPE, REOLINK_ONVIF_PORT, REOLINK_SSDP_RULE_NAME,
    REOLINK_SSDP_SERVICE_TYPE,
};
pub use crate::frigate::{
    config_request, decode_mqtt, events_request, latest_snapshot_path, parse_config, parse_events,
    parse_mqtt_event, parse_stats, parse_topic, stats_request, FrigateCamera, FrigateCameraStats,
    FrigateError, FrigateEvent, FrigateTopic, MqttMessage, DEFAULT_TOPIC_PREFIX,
};
pub use crate::http::{encode_request, parse_response, HttpError, HttpResponse};
pub use crate::net_policy::{
    classify_host, is_local_host, is_lan_ipv4_octets, is_lan_ipv6, validate_port, HostKind,
    NetPolicyError,
};
pub use crate::pure_codec::{
    deterministic_uuid, frigate_kind, is_valid_owned_prefix, is_valid_secret_handle,
    is_valid_topic_prefix, normalize_box, reduce, slugify_segment, timestamp, Backend,
    CameraTrack, EventMemo, FailureKind, FrigateEffect, FrigateFact, FrigateInput, FrigatePolicy,
    FrigateReducer, FrigateState, PolicyError, SnapshotKey, AVAILABILITY_FAILURE_THRESHOLD,
    CAMERA_SEGMENT, DEFAULT_LOOKBACK_SECS, DEFAULT_MAX_EVENTS_PER_POLL, MAX_CAMERAS,
    MAX_CAMERA_ALLOWLIST, SOURCE_SEGMENT, UNSCORED_DETECTION_CONFIDENCE,
};
pub use crate::reolink::{
    ai_kind, is_auth_failure, login_body, login_request, parse_ai_classes, parse_login_response,
    parse_poll_response, poll_request, snap_request, snapshot_query, with_token, AlarmState,
    LoginToken, ReolinkCommand, ReolinkDevice, ReolinkError, ReolinkPoll, CGI_PATH, MAX_CHANNEL,
};
pub use crate::schemas::{
    availability, availability_schema, camera_snapshot, camera_snapshot_schema, detection,
    detection_schema, doorbell_ring, doorbell_ring_schema, frigate_schema_names, frigate_schemas,
    frigate_schemas_with_history, motion, motion_schema, schema_descriptor, schema_name,
    Availability, BoundingBox, CameraSnapshot, Detection, DetectionKind, DoorbellRing,
    FrigateSchema, MotionEvent, SnapshotError, AVAILABILITY_SCHEMA, CAMERA_SNAPSHOT_SCHEMA,
    DETECTION_SCHEMA, DOORBELL_RING_SCHEMA, FRIGATE_SAFETY_CLASS, MOTION_SCHEMA, SNAPSHOT_KINDS,
};
pub use crate::transport::{
    frigate_exchange, reolink_exchange, DeviceCredential, HttpLink, ReolinkSession, SecretResolver,
    StaticSecretResolver, TransportError, TransportErrorKind, VaultSecretResolver,
    DEFAULT_MAX_RESPONSE_BYTES,
};
pub use crate::wire::{
    percent_encode, RequestPurpose, WireError, WireMethod, WireRequest, MAX_REQUEST_BODY_BYTES,
};
