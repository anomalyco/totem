//! `totem-adapter-camera`: clean-room ONVIF/RTSP camera adapter expressed strictly in Totem's
//! six primitives (Event, Path, Schema, Adapter, Route, Grant).
//!
//! A camera is a Thing that speaks a small set of versioned schemas:
//!
//! | Schema | Kind | Notes |
//! | --- | --- | --- |
//! | `camera.info@1` | state, retained | resolution, codecs, PTZ and two-way-audio capability |
//! | `camera.stream.request@1` | request | ask for a live stream |
//! | `camera.stream.offer@1` | event, `ephemeral` | a handle id, never a token or a usable URL |
//! | `motion@1` | event | shared motion schema, byte-identical to the HA bridge's descriptor |
//! | `detection@1` | event | `person`, `package`, `vehicle` or `pet` with confidence and bbox |
//! | `doorbell.ring@1` | event | a doorbell button press |
//! | `ptz.request@1` / `ptz.response@1` | request / response | pan, tilt, zoom and presets |
//! | `availability@1` | state, retained | `up` or `down`, byte-identical to the HTTP adapter's descriptor |
//!
//! # Video never touches the bus
//!
//! Stream handles are redeemed, not carried: an event
//! carries a handle id, never a usable token or URL, so a stored event is not a key. This
//! adapter therefore mints a short-lived, grant-epoch-bound
//! [`StreamCapabilityToken`](totem_adapter_sdk::totem_core::StreamCapabilityToken) and keeps it in a bounded
//! in-process table ([`StreamBroker`]). The offer event carries only the handle id, the
//! `totem-media-proxy` source id and path, the grant epoch and the expiry.
//!
//! **What is enforced, exactly.** The token is bound to the *camera adapter's own* principal
//! and its grant epoch, because [`AdapterContext::mint_stream_token`](totem_adapter_sdk::totem_core::AdapterContext)
//! can only mint for the calling adapter. [`StreamBroker::redeem`] re-verifies the signature,
//! the TTL and that live epoch, and `totem-media-proxy` re-checks the same principal's live
//! `Receive` grant and epoch for the whole session — so revoking any grant for the camera
//! adapter kills every outstanding offer and every live stream mid-chunk. A handle is
//! redeemable **only by the principal that requested it**.
//!
//! **Documented limitation.** A *viewer's* own grant revocation takes effect at that viewer's
//! next `camera.stream.request@1`, not mid-stream, because the public API cannot mint a token
//! on behalf of another principal. Closing that gap needs a core API that mints for an
//! authenticated session; see [`stream`] for the full statement.
//!
//! # Push or pull is hidden
//!
//! [`CameraBackend`] is polled internally; whether a vendor pushes analytics or the adapter
//! polls for them is invisible to flows. A backend that fails to answer never
//! blocks the poll loop and never emits a partial event: every backend call this adapter makes
//! — the startup probe, the startup and poll-loop stream-source refresh, the poll itself and a
//! PTZ command — is wrapped in an adapter-side timeout, and a camera that fails
//! [`AVAILABILITY_FAILURE_THRESHOLD`](backend::AVAILABILITY_FAILURE_THRESHOLD) polls in a row is
//! reported `down` through `availability@1` and `up` again on recovery. A
//! `camera.stream.request@1` never dials the camera: it reads the upstream the poll loop
//! cached, and is refused when that cache is empty.
//!
//! # Several cameras
//!
//! One adapter serves one camera. A home with several runs one adapter per camera, each named
//! with [`CameraAdapterConfig::with_adapter_name`], so each has its own principal, grants,
//! credential and connection health. A camera that does not answer, at start or later, reads
//! as down with the reason and keeps trying on its own; it never fails its adapter, so it never
//! stops another camera.
//!
//! # Privacy: `detection@1` and `doorbell.ring@1`
//!
//! Invariant 11 names camera events `private`, but `totem-core`'s `Schema` has no `private`
//! flag, so these two schemas are **private-class by convention** and MUST NOT be granted to
//! Agent-class (LLM) principals. The one hard enforcement available today is `ephemeral`,
//! which the core does enforce (no `Storage`, no `Agent` subscriber, whatever the grants):
//! [`camera_schemas_with_privacy`] and
//! [`CameraAdapterConfig::with_ephemeral_analytics`] register them `ephemeral` on request, at
//! the cost of making them live-only. See [`schemas`] for the full statement.
//!
//! # Everything is bounded
//!
//! Events per poll, offers in flight (globally and per requesting principal), upstream
//! headers, codec lists, detection boxes and every string coming from a camera are
//! length-capped and validated before use. Credentials for an ONVIF device are never logged,
//! never emitted and never included in a `Debug` rendering, and no network address ever
//! appears in an error — not even the operator's own egress CIDR, which a configuration
//! refusal deliberately does not echo. `Detection::zone` and `DoorbellRing::button` are
//! camera-supplied free text: capped and allowlisted, but data that must never be treated as an
//! instruction.
//!
//! # What the manifest and the backend must agree on
//!
//! Two pairings are enforced by [`CameraAdapter::new`] rather than left to documentation: a
//! backend may not dial wider than the manifest's egress rule
//! ([`CameraBackend::egress_rule`]), and a backend that holds raw secret material must be
//! paired with [`CameraAdapterConfig::camera_secret_handle`]
//! ([`CameraBackend::holds_direct_secret`]).
//!
//! # Clean room
//!
//! Nothing here is copied from another project. Behaviour was modelled from public
//! specifications: the ONVIF Core Specification (device, media and PTZ services) at
//! <https://www.onvif.org/specs/core/ONVIF-Core-Specification.pdf>, the ONVIF Media Service
//! Specification at <https://www.onvif.org/specs/srv/media/ONVIF-Media-Service-Spec.pdf>, the
//! ONVIF PTZ Service Specification at
//! <https://www.onvif.org/specs/srv/ptz/ONVIF-PTZ-Service-Spec.pdf>, and RFC 2326 (RTSP) at
//! <https://www.rfc-editor.org/rfc/rfc2326>.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod backend;
pub mod error;
pub mod mock;
pub mod onvif;
pub mod schemas;
pub mod stream;
pub mod unavailable;

pub use adapter::{CameraAdapter, CameraAdapterConfig, CameraState};
pub use backend::{
    BackendStreamSource, CameraBackend, CameraCapabilities, CameraEvent, PtzCommand, PtzOutcome,
    AVAILABILITY_FAILURE_THRESHOLD,
};
pub use error::{CameraError, CameraResult};
pub use mock::MockCameraBackend;
pub use onvif::{normalize_codec, OnvifBackend, OnvifConfig};
pub use unavailable::UnavailableCameraBackend;
pub use schemas::{
    availability, availability_schema, camera_info, camera_info_schema, camera_schemas,
    camera_schemas_with_privacy, camera_stream_offer, camera_stream_offer_schema,
    camera_stream_request, camera_stream_request_schema, detection, detection_schema,
    doorbell_ring, doorbell_ring_schema, motion, motion_schema, ptz_request, ptz_request_schema,
    ptz_response, ptz_response_schema, Availability, BoundingBox, CameraInfo, Detection,
    DetectionKind, DoorbellRing, MotionEvent, PtzAction, PtzRequest, PtzResponse, Resolution,
    StreamOffer, StreamRequest, AVAILABILITY_SCHEMA, CAMERA_INFO_SCHEMA,
    CAMERA_STREAM_OFFER_SCHEMA, CAMERA_STREAM_REQUEST_SCHEMA, DETECTION_SCHEMA,
    DOORBELL_RING_SCHEMA, MOTION_SCHEMA, PTZ_REQUEST_SCHEMA, PTZ_RESPONSE_SCHEMA,
};
pub use stream::{
    RedeemedStream, StreamBroker, StreamBrokerConfig, DEFAULT_MAX_OFFERS,
    DEFAULT_MAX_OFFERS_PER_PRINCIPAL, MAX_OFFERS_LIMIT, MAX_OFFERS_PER_PRINCIPAL_LIMIT,
};
