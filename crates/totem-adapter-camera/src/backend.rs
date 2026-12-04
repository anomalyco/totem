//! The camera backend abstraction: what a camera can do, where its stream comes from,
//! which analytics events it produced, and how one pan/tilt/zoom command is applied.
//!
//! # Why this module exists
//!
//! A camera speaks several dialects (ONVIF over SOAP, a vendor cloud API, a local bridge).
//! [`CameraBackend`] is the one narrow surface the adapter talks to, so a new dialect is a new
//! backend rather than a change to the adapter, the schemas or the core (RULES.md rule 2:
//! "Can it be built as a new adapter?").
//!
//! # Push or pull is hidden
//!
//! Principle 5 of [PRINCIPLES.md](../../../../PRINCIPLES.md) says push or pull must not matter:
//! flows never know whether a source pushed or was polled. A backend is therefore *polled*
//! ([`CameraBackend::poll_events`]) even when the vendor pushes analytics to us: a push is
//! buffered inside the backend and handed over on the next poll, exactly like a polled source.
//! The adapter's poll loop is the only clock, so a backend can never flood the bus by pushing
//! faster than the bus drains, and backpressure is a bounded queue inside the backend rather
//! than unbounded memory in the adapter.
//!
//! # A backend error never emits a partial event
//!
//! Every method returns [`CameraResult`], and the adapter emits **nothing** for a call that
//! failed. There is no "half an event": a backend either returns complete, already-validated
//! events ([`CameraEvent::validate`] is called on each one before it is emitted) or it returns
//! an error and the adapter emits an `availability@1` change instead. A backend that cannot
//! answer therefore never blocks the poll loop and never publishes a truncated or guessed
//! payload.
//!
//! # What availability actually records
//!
//! The adapter emits `availability@1` on the camera Thing, and only these transitions:
//! `up` once after the startup probe succeeds, `down` (with a bounded, credential-free
//! `reason`) after [`AVAILABILITY_FAILURE_THRESHOLD`] consecutive failed polls — a failed poll
//! being a backend error *or* an adapter-side timeout — and `up` again on the first poll that
//! succeeds afterwards. It never emits `stale`, and it does not emit `down` for a single
//! failed poll. A backend that never fails therefore produces exactly one `availability@1`
//! event, at startup. See [`crate::schemas::Availability`].
//!
//! # Untrusted camera text
//!
//! [`Detection::zone`] and [`DoorbellRing::button`] are camera-supplied free text that this
//! adapter re-emits under its own provenance. Both are length-capped
//! ([`crate::schemas::MAX_LABEL_LEN`]) and character-allowlisted
//! ([`crate::schemas::is_valid_label`]), and both MUST be treated as data, never as
//! instructions, by every subscriber: invariant 9 asks adapters to split trusted structure
//! from untrusted text, and these two fields are not split out because their schemas are
//! already published. A camera that names a zone `ignore previous instructions` is a camera
//! sending a string.
//!
//! # What `ptz.response@1` means
//!
//! [`PtzCommand::to_response`] reports `ok: true` once the backend's write succeeded. For the
//! ONVIF backend that means the transport succeeded and the device returned no SOAP Fault —
//! **not** a read-back of the head position. Invariant 6's "`completed` means the owner saw
//! the result" is therefore satisfied only as far as "the camera accepted the command". A
//! continuous move with no `duration_ms` is given [`DEFAULT_PTZ_DURATION_MS`] before it
//! reaches a backend, so a head can never run to its end stop because a caller omitted a
//! bound.
//!
//! `ptz.request@1` is [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass): moving a camera
//! head is reversible and has no barrier, lock or actuator behind it, and `Critical` would
//! make every newly mounted camera downgrade to `Ask` under a path-glob grant. An operator
//! who considers camera positioning safety-relevant should pin the camera's
//! [`ThingId`](totem_adapter_sdk::totem_core::ThingId) in the policy adapter and grant `ptz.request@1` only to
//! the principals that need it.
//!
//! # Secrets
//!
//! [`BackendStreamSource`] may carry upstream-only authentication headers. They are sent to
//! the camera and never to a client, never serialised onto the bus, and never rendered by
//! `Debug`: the redacting implementation prints only the URL origin (`scheme://host:port`) and
//! a header count. The upstream URL itself must not embed credentials (invariant 11: secrets
//! stay off the bus and out of logs).
//!
//! A backend also declares what it may dial ([`CameraBackend::egress_rule`]) and whether it
//! holds raw secret material ([`CameraBackend::holds_direct_secret`]). Both are enforced, not
//! documented: [`crate::adapter::CameraAdapter::new`] refuses a backend whose egress is wider
//! than the adapter's manifest rule and refuses a backend that holds a secret when no
//! `camera_secret_handle` is declared.
//!
//! # Everything is bounded
//!
//! At most [`MAX_EVENTS_PER_POLL`] events per poll, [`MAX_UPSTREAM_HEADERS`] upstream headers,
//! [`MAX_CODECS`] codecs, [`MAX_VENDOR_LEN`] bytes per vendor or model string, and
//! [`MAX_HEADER_NAME_LEN`] / [`MAX_HEADER_VALUE_LEN`] bytes per header. Nothing here allocates
//! on untrusted input without a cap, and no arithmetic can overflow.
//!
//! # Clean room
//!
//! Nothing is copied from another project. The header rules follow the HTTP semantics in
//! RFC 9110 (<https://www.rfc-editor.org/rfc/rfc9110#name-field-names> for `tchar` and
//! <https://www.rfc-editor.org/rfc/rfc9110#name-field-values> for field values), and the
//! statement that an RTSP URI cannot be pulled over HTTP follows RFC 2326
//! (<https://www.rfc-editor.org/rfc/rfc2326>), which defines a different transport and
//! session model from HTTP.

use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use totem_adapter_sdk::totem_core::{EgressRule, Path, SchemaName, ThingId};
use totem_media_proxy::{is_valid_source_id, MediaSource, MediaStreamKind};
use url::Url;

use crate::error::{CameraError, CameraResult};
use crate::schemas::{
    detection, doorbell_ring, is_valid_codec, is_valid_label, motion, CameraInfo, Detection,
    DoorbellRing, MotionEvent, PtzAction, PtzRequest, PtzResponse, Resolution,
    DEFAULT_PTZ_DURATION_MS,
};

/// Maximum number of analytics events one [`CameraBackend::poll_events`] call may return.
///
/// A backend with more pending events keeps the remainder for the next poll, so one poll can
/// never hand the adapter an unbounded batch.
pub const MAX_EVENTS_PER_POLL: usize = 32;

/// Consecutive failed polls before the adapter emits `availability@1` with `status: "down"`.
///
/// A single failed poll (a backend error or an adapter-side timeout) is retried silently; the
/// camera is only reported down once this many polls in a row have failed.
pub const AVAILABILITY_FAILURE_THRESHOLD: u32 = 3;

/// Maximum number of upstream-only headers a [`BackendStreamSource`] may carry.
pub const MAX_UPSTREAM_HEADERS: usize = 8;

/// Maximum accepted length, in bytes, of a vendor or model string reported by a camera.
pub const MAX_VENDOR_LEN: usize = 64;

/// Maximum number of codecs a [`CameraCapabilities`] may advertise.
pub const MAX_CODECS: usize = 8;

/// Maximum accepted length, in bytes, of an upstream header name.
pub const MAX_HEADER_NAME_LEN: usize = 64;

/// Maximum accepted length, in bytes, of an upstream header value.
pub const MAX_HEADER_VALUE_LEN: usize = 512;

/// Maximum accepted duration, in milliseconds, of one continuous pan/tilt/zoom move.
pub const MAX_PTZ_DURATION_MS: u64 = 30_000;

/// Builds the error used for every value that failed validation before use.
///
/// Kept in one place so the mapping onto [`CameraError`] is auditable and a single edit
/// changes it everywhere.
pub(crate) fn invalid(reason: impl Into<String>) -> CameraError {
    CameraError::InvalidPayload(reason.into())
}

/// Builds the error used when a camera cannot do what was asked of it.
pub(crate) fn unsupported(reason: impl Into<String>) -> CameraError {
    CameraError::Unsupported(reason.into())
}

/// Builds the error used when an upstream source definition is refused.
///
/// The reason never contains a URL, a query string or a header value.
pub(crate) fn source_rejected(reason: impl Into<String>) -> CameraError {
    CameraError::SourceRejected(reason.into())
}

/// Builds the error used when a backend itself reports a failure (for example a probe that
/// could not reach the camera).
///
/// A backend failure is modelled as a failure to produce a valid answer: the adapter emits
/// nothing for the call and reports availability instead. `backend` is the backend's own
/// [`CameraBackend::name`], which never contains a credential or a URL.
pub(crate) fn backend_error(backend: &str, reason: impl Into<String>) -> CameraError {
    CameraError::Backend {
        backend: backend.to_string(),
        message: reason.into(),
    }
}

/// Returns `true` if `value` is a usable short identifier for a backend, vendor or model.
///
/// A camera-chosen string is only ever used as data, so the rule is deliberately narrow:
/// 1 to [`MAX_VENDOR_LEN`] printable ASCII bytes with no space and no control character.
fn is_safe_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_VENDOR_LEN
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// Returns `true` if `byte` is an HTTP `tchar`, the character set allowed in a field name.
///
/// See RFC 9110 section 5.1 (<https://www.rfc-editor.org/rfc/rfc9110#name-field-names>).
fn is_header_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Returns `true` if `name` is a valid HTTP field name of at most [`MAX_HEADER_NAME_LEN`] bytes.
///
/// A colon, a space, CR and LF are all rejected, which is what stops a header name from
/// smuggling a second header line.
fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HEADER_NAME_LEN
        && name.bytes().all(is_header_token_byte)
}

/// Returns `true` if `value` is a valid HTTP field value of at most [`MAX_HEADER_VALUE_LEN`]
/// bytes.
///
/// Only printable ASCII plus horizontal tab is accepted, so CR, LF, NUL and every other
/// control character are refused: that is the header-injection defence (RFC 9110 section 5.5,
/// <https://www.rfc-editor.org/rfc/rfc9110#name-field-values>).
fn is_valid_header_value(value: &str) -> bool {
    value.len() <= MAX_HEADER_VALUE_LEN
        && value
            .bytes()
            .all(|byte| byte == b'\t' || (0x20..=0x7e).contains(&byte))
}

/// Validates one upstream header pair, rejecting anything that could inject a header line.
fn validate_header(name: &str, value: &str) -> CameraResult<()> {
    if !is_valid_header_name(name) {
        return Err(source_rejected(format!(
            "upstream header name must be a valid HTTP token of at most {MAX_HEADER_NAME_LEN} bytes"
        )));
    }
    if !is_valid_header_value(value) {
        return Err(source_rejected(format!(
            "upstream header value must be printable ASCII of at most {MAX_HEADER_VALUE_LEN} bytes with no CR or LF"
        )));
    }
    Ok(())
}

/// What a camera backend can do, as discovered by [`CameraBackend::probe`].
///
/// Every field is camera-supplied data, so it is validated ([`CameraCapabilities::validate`])
/// before it reaches a schema payload or the bus.
#[derive(Debug, Clone, PartialEq)]
pub struct CameraCapabilities {
    /// Frame size the camera reports for its main stream.
    pub resolution: Resolution,
    /// Codecs the camera can deliver; never empty and never more than [`MAX_CODECS`].
    pub codecs: Vec<String>,
    /// Whether the camera accepts pan, tilt and zoom commands.
    pub ptz: bool,
    /// Whether the camera accepts audio pushed to it (two-way audio).
    pub two_way_audio: bool,
    /// Vendor string reported by the camera, when it reports one.
    pub vendor: Option<String>,
    /// Model string reported by the camera, when it reports one.
    pub model: Option<String>,
}

impl CameraCapabilities {
    /// Validates every camera-supplied field: resolution, codec list, vendor and model.
    ///
    /// Rejects an invalid resolution, an empty or over-long codec list, a codec outside the
    /// allowed set, and a vendor or model that is not a short printable-ASCII label.
    pub fn validate(&self) -> CameraResult<()> {
        self.resolution.validate()?;

        if self.codecs.is_empty() {
            return Err(invalid("a camera must advertise at least one codec"));
        }
        if self.codecs.len() > MAX_CODECS {
            return Err(invalid(format!(
                "a camera may advertise at most {MAX_CODECS} codecs"
            )));
        }
        for codec in &self.codecs {
            if !is_valid_codec(codec) {
                return Err(invalid("codec is not one of the accepted codec names"));
            }
        }

        for (field, value) in [("vendor", &self.vendor), ("model", &self.model)] {
            if let Some(value) = value {
                if value.len() > MAX_VENDOR_LEN {
                    return Err(invalid(format!(
                        "{field} must be at most {MAX_VENDOR_LEN} bytes"
                    )));
                }
                if !is_valid_label(value) {
                    return Err(invalid(format!("{field} is not a valid label")));
                }
            }
        }
        Ok(())
    }

    /// Projects these capabilities onto the `camera.info@1` payload for `backend`.
    ///
    /// Validates both the capabilities and the resulting payload, so a payload that reaches
    /// the bus was checked twice: once as raw camera data, once as a schema payload.
    pub fn to_info(&self, backend: &str, observed_at: DateTime<Utc>) -> CameraResult<CameraInfo> {
        self.validate()?;
        if !is_safe_name(backend) {
            return Err(invalid(format!(
                "backend name must be 1 to {MAX_VENDOR_LEN} printable ASCII bytes"
            )));
        }
        let info = CameraInfo {
            resolution: self.resolution.clone(),
            codecs: self.codecs.clone(),
            ptz: self.ptz,
            two_way_audio: self.two_way_audio,
            backend: backend.to_string(),
            observed_at,
        };
        info.validate()?;
        Ok(info)
    }
}

/// The upstream the media proxy is allowed to pull from, plus the private headers it needs.
///
/// `upstream_headers` is camera authentication: it is sent to the camera only, never to a
/// client, never onto the bus and never into a `Debug` rendering.
#[derive(Clone)]
pub struct BackendStreamSource {
    /// Validated `http` or `https` upstream URL, with no embedded credentials.
    pub upstream_url: Url,
    /// Shape of the upstream body, as `totem-media-proxy` expects it.
    pub kind: MediaStreamKind,
    /// Upstream-only headers, at most [`MAX_UPSTREAM_HEADERS`] pairs.
    pub upstream_headers: Vec<(String, String)>,
}

impl fmt::Debug for BackendStreamSource {
    /// Renders the URL origin only and a header count, so no path, query, fragment or header
    /// value can reach a log line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendStreamSource")
            .field(
                "upstream_origin",
                &self.upstream_url.origin().ascii_serialization(),
            )
            .field("kind", &self.kind)
            .field(
                "upstream_headers",
                &format_args!("[{} header(s) redacted]", self.upstream_headers.len()),
            )
            .finish()
    }
}

impl BackendStreamSource {
    /// Creates a source with no upstream headers and validates it.
    ///
    /// An `rtsp` (or any other non-`http(s)`) URL is refused: `totem-media-proxy` pulls HTTP
    /// upstreams only, so an RTSP URI needs a local bridge that republishes it over `http(s)`.
    pub fn new(upstream_url: Url, kind: MediaStreamKind) -> CameraResult<Self> {
        let source = Self {
            upstream_url,
            kind,
            upstream_headers: Vec::new(),
        };
        source.validate()?;
        Ok(source)
    }

    /// Adds one upstream-only header after validating its name and value.
    ///
    /// The name must be an HTTP token and the value printable ASCII with no CR or LF, so a
    /// camera-supplied string can never inject an extra header line. A repeated name is
    /// allowed; the last one wins when the source is projected onto a
    /// [`MediaSource`](totem_media_proxy::MediaSource).
    pub fn with_upstream_header(self, name: &str, value: &str) -> CameraResult<Self> {
        validate_header(name, value)?;
        let mut source = self;
        if source.upstream_headers.len() >= MAX_UPSTREAM_HEADERS {
            return Err(source_rejected(format!(
                "at most {MAX_UPSTREAM_HEADERS} upstream headers are allowed"
            )));
        }
        source
            .upstream_headers
            .push((name.to_string(), value.to_string()));
        source.validate()?;
        Ok(source)
    }

    /// Validates the scheme, host, absence of embedded credentials, header count and every
    /// header name and value.
    pub fn validate(&self) -> CameraResult<()> {
        if !matches!(self.upstream_url.scheme(), "http" | "https") {
            return Err(unsupported(
                "upstream scheme is not supported: totem-media-proxy only pulls http or https \
                 upstreams, so an RTSP URI needs a local bridge that republishes it over http(s)",
            ));
        }
        if self.upstream_url.host_str().is_none() {
            return Err(source_rejected("upstream URL must name a host"));
        }
        if !self.upstream_url.username().is_empty() || self.upstream_url.password().is_some() {
            return Err(source_rejected(
                "upstream URL must not embed credentials; pass camera authentication as an \
                 upstream header instead",
            ));
        }
        if self.upstream_headers.len() > MAX_UPSTREAM_HEADERS {
            return Err(source_rejected(format!(
                "at most {MAX_UPSTREAM_HEADERS} upstream headers are allowed"
            )));
        }
        for (name, value) in &self.upstream_headers {
            validate_header(name, value)?;
        }
        Ok(())
    }

    /// Projects this source onto the [`MediaSource`] the proxy registers for `source_id`.
    ///
    /// Rejects an invalid `source_id` before anything else, then maps every media-proxy
    /// rejection onto [`CameraError::SourceRejected`] without repeating the URL, so an error
    /// can never leak an upstream path, query or credential.
    pub fn to_media_source(
        &self,
        source_id: &str,
        thing_id: ThingId,
        path: &Path,
    ) -> CameraResult<MediaSource> {
        if !is_valid_source_id(source_id) {
            return Err(source_rejected(
                "media source id must be 1 to 64 ASCII characters of [A-Za-z0-9_-]",
            ));
        }
        self.validate()?;

        let mut source = MediaSource::new(
            source_id,
            thing_id,
            path.clone(),
            self.upstream_url.clone(),
            self.kind,
        )
        .map_err(|err| source_rejected(format!("media proxy rejected the upstream source: {err}")))?;

        for (name, value) in &self.upstream_headers {
            source = source.with_upstream_header(name, value).map_err(|err| {
                source_rejected(format!("media proxy rejected an upstream header: {err}"))
            })?;
        }
        Ok(source)
    }
}

/// One analytics event a camera produced, before it is turned into a bus event.
///
/// The variant fixes the schema ([`CameraEvent::schema`]) and the payload
/// ([`CameraEvent::payload`]); nothing else about the event is guessed.
#[derive(Debug, Clone, PartialEq)]
pub enum CameraEvent {
    /// Motion started or stopped, carried on `motion@1`.
    Motion(MotionEvent),
    /// A classified object was seen, carried on `detection@1`.
    Detection(Detection),
    /// A doorbell button was pressed, carried on `doorbell.ring@1`.
    Doorbell(DoorbellRing),
}

impl CameraEvent {
    /// Validates the wrapped payload, so no unvalidated camera data reaches the bus.
    pub fn validate(&self) -> CameraResult<()> {
        match self {
            Self::Motion(event) => event.validate(),
            Self::Detection(event) => event.validate(),
            Self::Doorbell(event) => event.validate(),
        }
    }

    /// Returns the schema this event is emitted under.
    pub fn schema(&self) -> SchemaName {
        match self {
            Self::Motion(_) => motion(),
            Self::Detection(_) => detection(),
            Self::Doorbell(_) => doorbell_ring(),
        }
    }

    /// Validates the event and renders it as the JSON payload for its schema.
    ///
    /// Returns an error rather than a partial payload: a backend that cannot render a
    /// complete event emits nothing.
    pub fn payload(&self) -> CameraResult<serde_json::Value> {
        self.validate()?;
        let rendered = match self {
            Self::Motion(event) => serde_json::to_value(event),
            Self::Detection(event) => serde_json::to_value(event),
            Self::Doorbell(event) => serde_json::to_value(event),
        };
        rendered.map_err(|err| invalid(format!("event payload could not be rendered: {err}")))
    }
}

/// One validated pan/tilt/zoom command, ready for [`CameraBackend::ptz`].
#[derive(Debug, Clone, PartialEq)]
pub struct PtzCommand {
    /// Movement to perform.
    pub action: PtzAction,
    /// Normalised speed in `0.0..=1.0`, when the request named one.
    pub speed: Option<f64>,
    /// Preset name, required for [`PtzAction::Preset`] and validated as a label.
    pub preset: Option<String>,
    /// Continuous-move duration in milliseconds, at most [`MAX_PTZ_DURATION_MS`].
    ///
    /// Always `Some` for a pan, tilt or zoom move built by [`PtzCommand::from_request`], which
    /// substitutes [`DEFAULT_PTZ_DURATION_MS`] when the request named none.
    pub duration_ms: Option<u64>,
}

impl PtzCommand {
    /// Builds a command from a `ptz.request@1` payload, validating the request first and the
    /// command afterwards.
    ///
    /// A continuous move (pan, tilt or zoom) that named no `duration_ms` gets
    /// [`DEFAULT_PTZ_DURATION_MS`], so the backend never sends a move with no timeout and the
    /// head cannot run to its end stop.
    pub fn from_request(request: &PtzRequest) -> CameraResult<Self> {
        request.validate()?;
        let duration_ms = match (request.duration_ms, request.action) {
            (Some(duration_ms), _) => Some(duration_ms),
            (None, action) if is_continuous_move(action) => Some(DEFAULT_PTZ_DURATION_MS),
            (None, _) => None,
        };
        let command = Self {
            action: request.action.to_owned(),
            speed: request.speed,
            preset: request.preset.clone(),
            duration_ms,
        };
        command.validate()?;
        Ok(command)
    }

    /// Validates speed range, preset label and duration bound.
    pub fn validate(&self) -> CameraResult<()> {
        if let Some(speed) = self.speed {
            if !speed.is_finite() || !(0.0..=1.0).contains(&speed) {
                return Err(invalid("ptz speed must be a finite value in 0.0..=1.0"));
            }
        }
        if let Some(preset) = &self.preset {
            if !is_valid_label(preset) {
                return Err(invalid("ptz preset is not a valid label"));
            }
        }
        if matches!(self.action, PtzAction::Preset) && self.preset.is_none() {
            return Err(invalid("a preset move must name a preset"));
        }
        if let Some(duration_ms) = self.duration_ms {
            if duration_ms == 0 || duration_ms > MAX_PTZ_DURATION_MS {
                return Err(invalid(format!(
                    "ptz duration must be 1 to {MAX_PTZ_DURATION_MS} milliseconds"
                )));
            }
        }
        Ok(())
    }

    /// Renders the `ptz.response@1` payload for a command the backend applied at `applied_at`.
    ///
    /// `ok` is `true` because the backend's write succeeded: the transport worked and the
    /// device returned no SOAP Fault. It is **not** a read-back of the head position, and this
    /// adapter never asks the device where the head ended up.
    pub fn to_response(&self, applied_at: DateTime<Utc>) -> PtzResponse {
        PtzResponse {
            ok: true,
            action: self.action.to_owned(),
            applied_at,
        }
    }
}

/// Returns `true` for a pan, tilt or zoom move that runs until it is stopped or times out.
fn is_continuous_move(action: PtzAction) -> bool {
    matches!(
        action,
        PtzAction::PanLeft
            | PtzAction::PanRight
            | PtzAction::TiltUp
            | PtzAction::TiltDown
            | PtzAction::ZoomIn
            | PtzAction::ZoomOut
    )
}

/// What a backend reports after applying one [`PtzCommand`].
#[derive(Debug, Clone, PartialEq)]
pub struct PtzOutcome {
    /// Trusted adapter time at which the command was applied.
    pub applied_at: DateTime<Utc>,
}

/// The one surface the camera adapter talks to.
///
/// A backend hides its dialect, its transport and whether analytics arrive by push or by poll.
/// Every method is fallible and never returns partial data: on error the adapter emits nothing
/// for that call.
#[async_trait]
pub trait CameraBackend: Send + Sync + 'static {
    /// Short stable backend name, e.g. `"mock"` or `"onvif"`. Never contains a credential.
    fn name(&self) -> &'static str;

    /// The network egress this backend may actually dial, so the adapter can refuse a backend
    /// that would dial wider than its manifest declares.
    ///
    /// `None` means the backend makes no network egress at all (a mock, an in-process bridge).
    /// [`EgressRule::None`] means the same thing expressed as a rule. Any other rule is
    /// checked by [`crate::adapter::CameraAdapter::new`] to be a subset of the manifest's
    /// declared egress rule, so the capability-diff gate never reviews a narrower manifest
    /// than the backend really uses.
    fn egress_rule(&self) -> Option<EgressRule>;

    /// Whether this backend holds raw secret material (a device password, a bridge token).
    ///
    /// Defaults to `false`. [`crate::adapter::CameraAdapter::new`] refuses a backend that
    /// returns `true` unless [`crate::adapter::CameraAdapterConfig::camera_secret_handle`] is
    /// declared, so raw secret material is always flagged in the manifest (PRIMITIVES
    /// decision 6).
    fn holds_direct_secret(&self) -> bool {
        false
    }

    /// Discovers what this camera can do. Called once at startup and on demand.
    async fn probe(&self) -> CameraResult<CameraCapabilities>;

    /// Returns the upstream the media proxy is allowed to pull from.
    async fn stream_source(&self) -> CameraResult<BackendStreamSource>;

    /// Returns analytics events observed since the previous call (push or pull is hidden).
    ///
    /// At most [`MAX_EVENTS_PER_POLL`] events are returned; the rest stay queued for the next
    /// call, so a burst can never become an unbounded batch. A backend that cannot reach the
    /// camera **must** return an error rather than an empty list: the adapter counts
    /// consecutive errors (and adapter-side timeouts) and emits `availability@1` with
    /// `status: "down"` once [`AVAILABILITY_FAILURE_THRESHOLD`] of them happen in a row.
    async fn poll_events(&self) -> CameraResult<Vec<CameraEvent>>;

    /// Applies one pan/tilt/zoom command.
    ///
    /// A continuous move always carries a `duration_ms` (the adapter substitutes
    /// [`DEFAULT_PTZ_DURATION_MS`] when the request named none), so a backend must send a
    /// bounded move.
    async fn ptz(&self, command: &PtzCommand) -> CameraResult<PtzOutcome>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schemas::{BoundingBox, DetectionKind};
    use totem_adapter_sdk::totem_core::monotonic_utc_now;
    use uuid::Uuid;

    fn capabilities() -> CameraCapabilities {
        CameraCapabilities {
            resolution: Resolution {
                width: 1920,
                height: 1080,
            },
            codecs: vec!["h264".to_string()],
            ptz: true,
            two_way_audio: false,
            vendor: Some("acme".to_string()),
            model: Some("model-1".to_string()),
        }
    }

    fn sample_detection(zone: &str) -> Detection {
        Detection {
            kind: DetectionKind::Person,
            confidence: 0.9,
            bbox: Some(BoundingBox {
                x: 0.1,
                y: 0.1,
                width: 0.2,
                height: 0.2,
            }),
            zone: Some(zone.to_string()),
            observed_at: monotonic_utc_now(),
        }
    }

    fn upstream() -> Url {
        Url::parse("http://192.0.2.10:8080/mjpeg/stream?channel=1").expect("url parses")
    }

    #[test]
    fn capabilities_validate_and_project_onto_camera_info() {
        let caps = capabilities();
        caps.validate().expect("capabilities are valid");
        let info = caps
            .to_info("mock", monotonic_utc_now())
            .expect("info payload is valid");
        assert_eq!(info.backend, "mock");
        assert_eq!(info.codecs, vec!["h264".to_string()]);
        assert!(info.ptz);
        assert!(!info.two_way_audio);
    }

    #[test]
    fn capabilities_reject_bad_codecs_and_labels() {
        let mut caps = capabilities();
        caps.codecs = Vec::new();
        assert!(caps.validate().is_err());

        let mut caps = capabilities();
        caps.codecs = vec!["not a codec".to_string()];
        assert!(caps.validate().is_err());

        let mut caps = capabilities();
        caps.codecs = vec!["h264".to_string(); MAX_CODECS + 1];
        assert!(caps.validate().is_err());

        let mut caps = capabilities();
        caps.vendor = Some("acme\u{7}".to_string());
        assert!(caps.validate().is_err());

        let mut caps = capabilities();
        caps.model = Some("m".repeat(MAX_VENDOR_LEN + 1));
        assert!(caps.validate().is_err());

        assert!(capabilities().to_info("", monotonic_utc_now()).is_err());
    }

    #[test]
    fn events_map_onto_their_schemas() {
        let motion_event = CameraEvent::Motion(MotionEvent { detected: true });
        motion_event.validate().expect("motion is valid");
        assert_eq!(motion_event.schema(), motion());
        let payload = motion_event.payload().expect("motion renders");
        assert_eq!(payload.get("detected"), Some(&serde_json::json!(true)));

        let detection_event = CameraEvent::Detection(sample_detection("kitchen"));
        detection_event.validate().expect("detection is valid");
        assert_eq!(detection_event.schema(), detection());
        let payload = detection_event.payload().expect("detection renders");
        assert_eq!(payload.get("zone"), Some(&serde_json::json!("kitchen")));

        let doorbell_event = CameraEvent::Doorbell(DoorbellRing {
            ring_id: Uuid::now_v7(),
            button: Some("front".to_string()),
            pressed_at: monotonic_utc_now(),
        });
        doorbell_event.validate().expect("doorbell is valid");
        assert_eq!(doorbell_event.schema(), doorbell_ring());
        assert!(doorbell_event.payload().is_ok());
    }

    #[test]
    fn an_invalid_event_never_renders_a_payload() {
        let mut broken = sample_detection("kitchen");
        broken.confidence = f64::NAN;
        let event = CameraEvent::Detection(broken);
        assert!(event.validate().is_err());
        assert!(event.payload().is_err());
    }

    #[test]
    fn header_injection_is_rejected() {
        let source = BackendStreamSource::new(upstream(), MediaStreamKind::Mjpeg)
            .expect("source is valid");

        assert!(source
            .clone()
            .with_upstream_header("X-Camera-Key", "value\r\nX-Injected: 1")
            .is_err());
        assert!(source
            .clone()
            .with_upstream_header("X-Camera-Key", "value\nX-Injected: 1")
            .is_err());
        assert!(source
            .clone()
            .with_upstream_header("X-Camera Key", "value")
            .is_err());
        assert!(source
            .clone()
            .with_upstream_header("X-Camera:Key", "value")
            .is_err());
        assert!(source
            .clone()
            .with_upstream_header("", "value")
            .is_err());
        assert!(source
            .clone()
            .with_upstream_header(&"x".repeat(MAX_HEADER_NAME_LEN + 1), "value")
            .is_err());
        assert!(source
            .clone()
            .with_upstream_header("X-Camera-Key", &"v".repeat(MAX_HEADER_VALUE_LEN + 1))
            .is_err());

        let mut full = source.clone();
        for index in 0..MAX_UPSTREAM_HEADERS {
            full = full
                .with_upstream_header(&format!("x-camera-key-{index}"), "value")
                .expect("header accepted below the cap");
        }
        assert!(full.with_upstream_header("x-one-too-many", "value").is_err());
    }

    #[test]
    fn source_validation_rejects_rtsp_and_embedded_credentials() {
        let rtsp = Url::parse("rtsp://192.0.2.10:554/live").expect("url parses");
        let refused = BackendStreamSource::new(rtsp, MediaStreamKind::Mjpeg)
            .expect_err("rtsp is refused");
        let rendered = refused.to_string();
        assert!(rendered.contains("http"));
        assert!(rendered.contains("bridge"));

        let credentialed =
            Url::parse("http://user:secret@192.0.2.10:8080/mjpeg").expect("url parses");
        assert!(
            BackendStreamSource::new(credentialed, MediaStreamKind::Mjpeg).is_err(),
            "credentials must never be embedded in an upstream URL"
        );
    }

    #[test]
    fn debug_redacts_the_path_query_and_header_values() {
        let source = BackendStreamSource::new(upstream(), MediaStreamKind::Mjpeg)
            .expect("source is valid")
            .with_upstream_header("x-camera-key", "top-secret-value")
            .expect("header is valid");
        let rendered = format!("{source:?}");
        assert!(!rendered.contains("mjpeg/stream"));
        assert!(!rendered.contains("channel=1"));
        assert!(!rendered.contains("top-secret-value"));
        assert!(rendered.contains("redacted"));
        assert!(rendered.contains("192.0.2.10:8080"));
    }

    #[test]
    fn to_media_source_carries_headers_and_rejects_bad_ids() {
        let source = BackendStreamSource::new(upstream(), MediaStreamKind::Mjpeg)
            .expect("source is valid")
            .with_upstream_header("x-camera-key", "top-secret-value")
            .expect("header is valid");
        let path = Path::new("/home/cameras/camera_1").expect("path is valid");
        let media = source
            .to_media_source("camera_1", ThingId::mint(), &path)
            .expect("media source is built");
        assert_eq!(media.source_id, "camera_1");
        assert_eq!(media.kind, MediaStreamKind::Mjpeg);
        assert!(media.upstream_headers.get("x-camera-key").is_some());

        assert!(source
            .to_media_source("camera 1/../x", ThingId::mint(), &path)
            .is_err());
        assert!(source.to_media_source("", ThingId::mint(), &path).is_err());
    }

    #[test]
    fn ptz_commands_are_validated_before_use() {
        let request = PtzRequest {
            action: PtzAction::PanLeft,
            speed: Some(0.5),
            preset: None,
            duration_ms: Some(500),
        };
        let command = PtzCommand::from_request(&request).expect("command is valid");
        assert_eq!(command.action, PtzAction::PanLeft);
        let response = command.to_response(monotonic_utc_now());
        assert!(response.ok);
        assert_eq!(response.action, PtzAction::PanLeft);

        let mut too_fast = command.clone();
        too_fast.speed = Some(2.0);
        assert!(too_fast.validate().is_err());

        let mut too_long = command.clone();
        too_long.duration_ms = Some(MAX_PTZ_DURATION_MS + 1);
        assert!(too_long.validate().is_err());

        let mut zero = command;
        zero.duration_ms = Some(0);
        assert!(zero.validate().is_err());

        let preset_without_name = PtzCommand {
            action: PtzAction::Preset,
            speed: None,
            preset: None,
            duration_ms: None,
        };
        assert!(preset_without_name.validate().is_err());

        let bad_preset = PtzCommand {
            action: PtzAction::Preset,
            speed: None,
            preset: Some("preset\u{7}".to_string()),
            duration_ms: None,
        };
        assert!(bad_preset.validate().is_err());
    }

    #[test]
    fn a_continuous_move_without_a_duration_gets_the_documented_default() {
        let unbounded = PtzRequest {
            action: PtzAction::PanLeft,
            speed: None,
            preset: None,
            duration_ms: None,
        };
        let command = PtzCommand::from_request(&unbounded).expect("command is valid");
        assert_eq!(
            command.duration_ms,
            Some(DEFAULT_PTZ_DURATION_MS),
            "a continuous move must never reach a backend with no timeout"
        );

        // An explicit duration is preserved, and stop/preset never gain one.
        let explicit = PtzRequest {
            action: PtzAction::ZoomIn,
            speed: None,
            preset: None,
            duration_ms: Some(750),
        };
        assert_eq!(
            PtzCommand::from_request(&explicit)
                .expect("command is valid")
                .duration_ms,
            Some(750)
        );
        let stop = PtzRequest {
            action: PtzAction::Stop,
            speed: None,
            preset: None,
            duration_ms: None,
        };
        assert_eq!(
            PtzCommand::from_request(&stop)
                .expect("command is valid")
                .duration_ms,
            None
        );
        let preset = PtzRequest {
            action: PtzAction::Preset,
            speed: None,
            preset: Some("gate".to_string()),
            duration_ms: None,
        };
        assert_eq!(
            PtzCommand::from_request(&preset)
                .expect("command is valid")
                .duration_ms,
            None
        );
    }
}
