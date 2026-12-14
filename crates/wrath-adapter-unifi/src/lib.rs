//! `wrath-adapter-unifi`: a clean-room, local-first adapter for a UniFi OS console.
//!
//! One console runs two applications this adapter reads:
//!
//! - **UniFi Network** — the active Wi-Fi/wired client table, which becomes `presence@1` for
//!   the people whose client addresses an operator configures.
//! - **UniFi Protect** — cameras, doorbells and smart detections, which become `motion@1`,
//!   `detection@1`, `doorbell.ring@1` and `camera.status@1`.
//!
//! Everything happens on the LAN: `https://<console>` for the two JSON resources and
//! `wss://<console>/proxy/protect/ws/updates` for the Protect push stream. No cloud account, no
//! vendor API key from ui.com and no outbound request beyond the console's own address.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`inflate`], [`packet`], [`network`], [`protect`], [`pure_codec`],
//!   always compiled) is a total function from values to values. It frames and parses every
//!   byte the console sends, decides which paths exist, which schemas a Thing publishes and
//!   what each input means, and encodes the requests that go back out. It has no socket, no
//!   clock, no lock, no random source and no way to abort the process, so a recorded session
//!   replays to exactly the same facts. Time enters only as an `at_ms` value on each input, and
//!   secrets never enter at all.
//! - **The shell** ([`transport`], [`adapter`]) supplies everything a value cannot: the HTTPS
//!   client, the pinned TLS session, the socket, the credential header, Thing mounting and fact
//!   emission. It holds no second copy of the UniFi model and never interprets a body or a
//!   frame itself.
//!
//! `tests/boundary_rules.rs` enforces that split textually, so an effect cannot quietly move
//! into the core and a second encoder cannot appear in the shell.
//!
//! # Wrath surface
//!
//! | Path | Schemas | Meaning |
//! | --- | --- | --- |
//! | `<prefix>/console` | `availability@1` | whether the console source is answering |
//! | `<prefix>/presence/<person>` | `presence@1` | one tracked person's Wi-Fi presence |
//! | `<prefix>/cameras/<camera>` | `motion@1`, `detection@1`, `doorbell.ring@1`, `camera.status@1` | one Protect camera |
//!
//! Five of those six schemas are owned by other crates in this workspace and are reused by
//! delegation, so their descriptors cannot drift; `camera.status@1` is new here. This adapter
//! is **read-only**: it accepts no Request, exposes no actuator and never carries video. See
//! [`schemas`].
//!
//! # Authentication
//!
//! The credential is a `secret://` handle resolved through `wrath-adapter-vault`'s own naming
//! rules, presented as one header — `X-API-Key`, a `TOKEN` session cookie, or a bearer token.
//! Which of those a console accepts depends on the endpoint and the UniFi OS version; see the
//! sources below. The handle is what the manifest declares; the secret is resolved per request
//! and never logged, never emitted and never handed to the pure core.
//!
//! # TLS
//!
//! A console presents a self-signed certificate, so pinning is the normal configuration. The
//! updates socket uses the SDK's pinned bridge-certificate verifier, which accepts an exact DER
//! match against the pinned certificate; HTTPS uses the SDK's hardened client with the pinned
//! certificate as its only root. Cleartext is refused unless the console is a loopback address
//! and the operator asks for it, which exists so a simulated console can be exercised.
//!
//! # Discovery
//!
//! [`discovery`] ships two declarative fingerprints, both marked **unverified**. The
//! authoritative Ubiquiti fingerprint is a UDP/TCP port 10001 discovery probe, which is neither
//! mDNS nor SSDP and therefore cannot be expressed as a catalog rule; an operator configures
//! the console address with [`UnifiAdapterConfig::with_console`].
//!
//! # Sources
//!
//! With `integration_api = true`, an API key reads local sites, connected clients and
//! camera status by polling. See <https://developer.ui.com/network/v11.1.61/openapi.json>
//! and <https://developer.ui.com/protect/v7.4.118/get-v1cameras>.
//!
//! The classic endpoints are undocumented by Ubiquiti. The endpoints, field names and the
//! binary packet format below were modelled from public reverse-engineering write-ups; nothing
//! was copied from another project, and every inference is marked in the module that makes it.
//!
//! - Protect updates socket, its two-frame binary format and the action/payload frame fields:
//!   <https://www.npmjs.com/package/unifi-protect-native> and
//!   <https://github.com/hjdhjd/unifi-protect>
//! - `lastUpdateId` as the resume cursor, and `smartDetectZone` event items:
//!   <https://github.com/NRCHKB/node-red-contrib-unifi-os/discussions/30>
//! - Camera `isMotionDetected`, `lastMotion`, `lastRing` and `smartDetectTypes`, and
//!   `unifi.local` as a console address:
//!   <https://github.com/awestley/MMM-UniFiProtect>
//! - Bootstrap authentication (a session cookie is required; an API key is not accepted there):
//!   <https://github.com/uilibs/uiprotect/discussions/442>
//! - UniFi Network endpoints, the `/proxy/network` prefix and `/api/auth/login`:
//!   <https://ubntwiki.com/products/software/unifi-controller/api>
//! - Session cookie and CSRF token for the legacy Network API:
//!   <https://www.mostlynetworks.com/2026/10/authenticating-to-the-unifi-legacy-api/>
//! - Ubiquiti device discovery on UDP/TCP port 10001:
//!   <https://help.uisp.com/hc/en-us/articles/22591202620823-EdgeRouter-Ubiquiti-Device-Discovery>
//! - zlib and DEFLATE, for the compressed frame payloads: <https://www.rfc-editor.org/rfc/rfc1950>
//!   and <https://www.rfc-editor.org/rfc/rfc1951>
//!
//! # Example
//!
//! ```
//! use wrath_adapter_unifi::packet::{decode_update_packet, ActionFrame, PayloadFrame};
//! use wrath_adapter_unifi::pure_codec::{
//!     is_local_host, network_clients_path, UnifiInput, UnifiPolicy, UnifiReducer,
//! };
//!
//! // No socket, no clock, no credential: values in, values out.
//! assert!(is_local_host("192.168.1.1"));
//! assert!(!is_local_host("8.8.8.8"));
//! assert_eq!(
//!     network_clients_path("default", false).expect("path"),
//!     "/proxy/network/api/s/default/stat/sta"
//! );
//!
//! // A camera update packet becomes motion, and the reducer decides what that means.
//! let bytes = wrath_adapter_unifi::packet::encode_update_packet(
//!     &ActionFrame::new("update", "camera-1", "camera"),
//!     &PayloadFrame::Json(serde_json::json!({ "isMotionDetected": true })),
//! )?;
//! let packet = decode_update_packet(&bytes)?;
//! assert_eq!(packet.action.model_key, "camera");
//!
//! let mut reducer = UnifiReducer::new(UnifiPolicy::new("/unifi").with_protect(true));
//! let effects = reducer.reduce(UnifiInput::ProtectPacket { bytes, at_ms: 1_700_000_000_000 });
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     wrath_adapter_unifi::pure_codec::UnifiEffect::EmitFact { .. }
//! )));
//! # Ok::<(), wrath_adapter_unifi::packet::PacketError>(())
//! ```

#![forbid(unsafe_code)]

pub mod adapter;
pub mod discovery;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod inflate;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod network;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod packet;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod protect;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod pure_codec;
pub mod schemas;
pub mod transport;

pub use crate::adapter::{
    is_permitted_console_host, TrackedClientSpec, UnifiAdapter, UnifiAdapterConfig,
    DEFAULT_ADAPTER_NAME, DEFAULT_CONNECT_TIMEOUT, DEFAULT_LOCAL_CIDRS, DEFAULT_OWNED_PREFIX,
    DEFAULT_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT, DEFAULT_SITE, DEFAULT_STARTUP_WAIT,
    SUPPORTED_AUTH_KINDS,
};
pub use crate::discovery::{
    unifi_discovery_rules, unifi_discovery_rules_json, UnifiDiscoveryRule, UNIFI_ADAPTER_ID,
    UNIFI_DEFAULT_HTTPS_PORT, UNIFI_DISCOVERY_PROBE_PORT, UNIFI_DISPLAY_NAME,
    UNIFI_LOCAL_HOST_SUFFIX, UNIFI_MDNS_INSTANCE_PREFIX, UNIFI_MDNS_RULE_NAME,
    UNIFI_MDNS_SERVICE_TYPE, UNIFI_SSDP_RULE_NAME, UNIFI_SSDP_SERVER_HEADER,
    UNIFI_SSDP_SERVER_SUBSTRING, UNIFI_SSDP_SERVICE_TYPE,
};
pub use crate::inflate::{adler32, inflate_raw, inflate_zlib, InflateError, MAX_INFLATED_BYTES};
pub use crate::network::{
    parse_client_table, ClientRow, ClientTable, MacAddress, NetworkError, MAX_CLIENT_ROWS,
};
pub use crate::packet::{
    action_frame_from_json, decode_frame_header, decode_update_packet, encode_frame_header,
    encode_subscribe_packet, encode_update_packet, frame_body_bytes, is_valid_action, is_valid_id,
    is_valid_model_key, ActionFrame, FrameHeader, PacketError, PayloadFrame, UpdatePacket,
    FORMAT_BUFFER, FORMAT_JSON, FORMAT_UTF8, HEADER_LEN, MAX_ACTION_FRAME_BYTES, MAX_PACKET_BYTES,
    MAX_PAYLOAD_FRAME_BYTES, PACKET_TYPE_ACTION, PACKET_TYPE_PAYLOAD,
};
pub use crate::protect::{
    camera_fields, parse_bootstrap, parse_camera_update, parse_event_item, smart_kind,
    CameraFields, EventItem, ProtectBootstrap, ProtectCamera, ProtectError, SmartKind, MAX_CAMERAS,
};
pub use crate::pure_codec::{
    auth_header_name, auth_value_prefix, deterministic_uuid, is_local_host, is_valid_owned_prefix,
    is_valid_secret_handle, is_valid_site, network_clients_path, protect_bootstrap_path,
    protect_updates_path, reduce, slugify_segment, timestamp, CameraStatusKey, CameraTrack,
    FailureKind, PolicyError, PresenceTrack, RequestPurpose, TrackedClient, UnifiAuthKind,
    UnifiEffect, UnifiFact, UnifiInput, UnifiPolicy, UnifiReducer, UnifiRequest, UnifiState,
    AVAILABILITY_FAILURE_THRESHOLD, DEFAULT_JOIN_CONFIRM_MS, DEFAULT_LEAVE_AFTER_MS,
    MAX_TRACKED_CLIENTS, PRESENCE_CONFIDENCE, UNSCORED_DETECTION_CONFIDENCE,
};
pub use crate::schemas::{
    availability, camera_status, camera_status_schema, schema_descriptor, schema_name,
    unifi_schema_names, unifi_schemas, unifi_schemas_with_history, CameraStatus, UnifiSchema,
    AVAILABILITY_SCHEMA, CAMERA_STATUS_SCHEMA, DETECTION_SCHEMA, DOORBELL_RING_SCHEMA,
    MOTION_SCHEMA, PRESENCE_SCHEMA, UNIFI_SAFETY_CLASS,
};
pub use crate::transport::{
    HttpsUnifiTransport, StaticUnifiSecretResolver, UnifiCredential, UnifiError,
    UnifiSecretResolver, UnifiTransport, UnifiTransportConfig, UnifiUpdateStream,
    DEFAULT_MAX_RESPONSE_BYTES, MAX_SOCKET_MESSAGE_BYTES,
};
