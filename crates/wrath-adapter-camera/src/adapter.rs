//! The camera [`AdapterApp`]: one mounted Thing, a bounded poll loop and two request handlers.
//!
//! This module is the composition root of the crate. It owns no protocol code: everything that
//! speaks to a camera lives behind [`CameraBackend`], everything that mints or redeems a stream
//! handle lives in [`StreamBroker`], and every payload shape lives in [`crate::schemas`].
//!
//! # How a camera maps onto the six primitives
//!
//! - **Thing**: exactly one, mounted at [`CameraAdapterConfig::path`], for example
//!   `/home/cameras/camera_1`. A camera is not a special device type in the core; it is a Thing
//!   that speaks a set of schemas.
//! - **Schema**: `camera.info@1` (retained state), `camera.stream.request@1` and
//!   `ptz.request@1` (requests), `camera.stream.offer@1` and `ptz.response@1` (answers), and
//!   `motion@1`, `detection@1`, `doorbell.ring@1` (events). No camera word ever enters
//!   `wrath-core`.
//! - **Event**: every observation is an immutable Fact on the Thing. Requests are answered with
//!   a correlated Response, so "the camera moved" and "the camera accepted the move" stay
//!   distinct.
//! - **Path**: the Thing's path is a mutable mount; identity is its [`wrath_adapter_sdk::wrath_core::ThingId`].
//!   The adapter owns exactly its camera path and anything mounted beneath it
//!   ([`CameraAdapterConfig::owned_prefix`]) and never claims a wider tree: every Emit and
//!   Receive grant the SDK derives from the manifest is scoped to that path, so a sibling
//!   Thing under the same parent is not covered by this adapter's grants.
//! - **Route / Grant**: the SDK derives the Emit and Receive grants for the declared schemas
//!   under the owned prefix; the adapter asks for nothing else on the bus. Its sandbox egress
//!   is declared from [`CameraAdapterConfig::egress_cidrs`], which defaults to loopback only
//!   ([`LOCAL_EGRESS_CIDRS`]) and is validated against
//!   [`wrath_adapter_sdk::wrath_core::is_strictly_local_cidr`] — a camera adapter has no reason to reach the
//!   internet, and an ONVIF device credential must never be exfiltratable (Exfiltration
//!   Triangle, decision 6). Loopback is **not** sufficient for a real camera: a LAN camera
//!   needs its own CIDR in that list, and the manifest the capability-diff gate reviews must
//!   say so. An ONVIF backend that holds a raw Basic-auth password MUST be paired with
//!   [`CameraAdapterConfig::camera_secret_handle`], which declares `secret_mode: direct` so
//!   the raw secret material is flagged at install. Both pairings are
//!   enforced, not documented: [`CameraAdapter::new`] refuses a backend whose
//!   [`CameraBackend::egress_rule`] is wider than the manifest rule and refuses a backend whose
//!   [`CameraBackend::holds_direct_secret`] is `true` with no secret handle declared.
//!
//! The SDK's request-handler registration would also add `Emit` grants for
//! `camera.stream.request@1` and `ptz.request@1`; this adapter never emits those schemas (it
//! answers with `camera.stream.offer@1`, `ptz.response@1` or `adapter.error@1`), so it
//! registers its handlers as raw JSON handlers on a schema **family** pattern instead, which
//! adds no Emit grant at all. The `Receive` grants for the two request schemas come from the
//! Thing declaration and stay scoped to the camera path.
//!
//! # Video never touches the bus
//!
//! Invariant 10: an event carries a handle id, never a usable token or URL. A
//! `camera.stream.request@1` is answered with a `camera.stream.offer@1` that contains only the
//! handle id, the media-proxy source id, the proxy path, the grant epoch and an expiry. The
//! bytes never appear. The handle is redeemable in process through [`StreamBroker::redeem`]
//! **only by the principal that requested it**, and only while the camera adapter's own grant
//! epoch is unchanged; `wrath-media-proxy` then re-checks that principal's live `Receive`
//! grant and epoch for the whole session, so revoking any grant for the camera adapter kills
//! every outstanding offer and every live stream mid-chunk. A *viewer's* own grant revocation
//! takes effect at that viewer's next `camera.stream.request@1`, not mid-stream, because the
//! public mint API cannot mint a token on behalf of another principal. A stored offer is
//! therefore never a key, and the one gap is documented in [`crate::stream`].
//!
//! # Push or pull is hidden
//!
//! The backend is polled on an interval inside the adapter. Whether a vendor pushes analytics
//! or the adapter has to ask for them is invisible to flows and to other adapters:
//! both produce the same Facts on the same Thing. A poll that fails is logged and retried on
//! the next tick; a poll never emits a partial event and never stops the loop. Every backend
//! call this adapter makes — the startup probe, the startup and poll-loop stream-source
//! refresh, the poll itself and a PTZ command — is wrapped in an adapter-side timeout, so a
//! hanging third-party backend can stall neither event emission, offer pruning nor a request
//! handler. The poll-loop timeout is derived from the poll interval; the startup probe uses the
//! separate, configurable [`CameraAdapterConfig::startup_timeout`].
//!
//! # Availability
//!
//! The adapter emits `availability@1` on the camera Thing: `up` once after the startup probe
//! succeeds, `down` with a bounded credential-free `reason` after
//! [`AVAILABILITY_FAILURE_THRESHOLD`] consecutive failed polls (a backend error or an
//! adapter-side timeout), and `up` again on recovery. It never emits `stale`.
//!
//! A camera that does not answer at start does **not** fail the adapter: a home has several
//! cameras, the hub watches every camera adapter of the integration together, and one failed
//! adapter would stop the others. Instead the camera reads as `down` with the reason, its
//! connection health says it is not connected, nothing it has not seen is published (no
//! `camera.info@1`, no media source, no stream offer), and every poll tick tries to bring it up
//! again until it answers. The
//! published availability is only changed **after** the corresponding event was emitted
//! successfully, so a failed emit leaves the flag and the retained state agreeing and the next
//! tick retries.
//!
//! # Requests, not writes
//!
//! Nothing here writes another adapter's state. PTZ is a request: the caller
//! emits `ptz.request@1`, this adapter answers with `ptz.response@1` saying the camera accepted
//! the command, and the media proxy answers stream requests with an offer rather than by
//! handing out a URL.
//!
//! # Everything is bounded
//!
//! At most [`MAX_EVENTS_PER_POLL`] events are emitted per tick, at most
//! [`MAX_OFFERS_LIMIT`] offers are in flight (enforced by the broker, which also caps offers
//! per requesting principal), the poll interval is clamped to
//! [`MIN_POLL_INTERVAL`]..=[`MAX_POLL_INTERVAL`], the path is capped at [`MAX_PATH_LEN`]
//! bytes and [`MAX_PATH_SEGMENTS`] segments, and every error message that leaves this module
//! is capped at [`MAX_ERROR_MESSAGE_LEN`] characters with credential-looking text redacted.
//! No collection in this module grows with input: the poll loop holds one bounded `Vec` per
//! tick and nothing else.

use std::fmt;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use parking_lot::RwLock;
use tokio::time::MissedTickBehavior;
use wrath_adapter_sdk::{
    AdapterApp, AdapterRuntime, EgressPolicy, HandlerResponse, RequestContext, SdkError, SdkResult,
};
use wrath_adapter_sdk::wrath_core::{
    is_strictly_local_cidr, monotonic_utc_now, BusAction, EgressRule, Grant, GrantEffect,
    GrantTarget, Path, PathGlob, PrincipalId, SchemaName, SchemaPattern,
};
use wrath_media_proxy::{is_valid_source_id, media_stream_schema_name, MediaSourceRegistry};
use url::Url;

use crate::backend::{
    BackendStreamSource, CameraBackend, CameraCapabilities, PtzCommand, AVAILABILITY_FAILURE_THRESHOLD,
    MAX_EVENTS_PER_POLL,
};
use crate::error::{CameraError, CameraResult};
use wrath_adapter_sdk::schemas::CameraEventHistory;
use crate::schemas::{
    availability, availability_schema, camera_info, camera_schemas_with_history,
    camera_stream_offer, camera_stream_request, detection, doorbell_ring, motion, ptz_request,
    ptz_response, Availability, PtzRequest, StreamRequest, MIN_OFFER_TTL_SECS,
};
use crate::stream::{StreamBroker, StreamBrokerConfig, DEFAULT_MAX_OFFERS_PER_PRINCIPAL};

/// Offer lifetime used when none is configured.
///
/// Re-exported from [`crate::schemas`] so the adapter and the broker can never disagree.
pub use crate::schemas::DEFAULT_OFFER_TTL_SECS;

/// Longest offer lifetime this adapter will ask the broker for.
///
/// Re-exported from [`crate::schemas`] so the adapter and the broker can never disagree.
pub use crate::schemas::MAX_OFFER_TTL_SECS;

/// Number of outstanding stream offers allowed when none is configured.
///
/// Re-exported from [`crate::stream`] so the adapter's default is the broker's default.
pub use crate::stream::DEFAULT_MAX_OFFERS;

/// Hard cap on outstanding stream offers for one camera.
///
/// Re-exported from [`crate::stream`]: the adapter-level validators below use exactly the
/// broker's bounds, so a value the adapter accepts is a value the broker accepts.
pub use crate::stream::MAX_OFFERS_LIMIT;

/// Hard cap on the per-requesting-principal offer cap.
///
/// Re-exported from [`crate::stream`] for the same reason as [`MAX_OFFERS_LIMIT`].
pub use crate::stream::MAX_OFFERS_PER_PRINCIPAL_LIMIT;

/// Default adapter name, and therefore the `/adapters/wrath-adapter-camera` principal.
///
/// Each camera runs as its own adapter. A home with one camera may keep this name; every
/// further camera needs its own ([`CameraAdapterConfig::with_adapter_name`]), because a
/// principal can be registered only once.
pub const ADAPTER_NAME: &str = "wrath-adapter-camera";

/// Longest adapter name accepted, in bytes.
pub const MAX_ADAPTER_NAME_LEN: usize = 128;

/// Default network egress this adapter declares: loopback only.
///
/// Loopback is enough for the media proxy and for a camera bridged onto the local host, and
/// nothing wider is ever declared by default. It is **not** enough for a camera on the LAN:
/// such a camera needs its own strictly-local CIDR in
/// [`CameraAdapterConfig::egress_cidrs`] (for example `192.168.0.0/16`), and the manifest the
/// capability-diff gate reviews must match what the backend actually dials.
pub const LOCAL_EGRESS_CIDRS: [&str; 1] = ["127.0.0.1/32"];

/// Maximum accepted length, in bytes, of a declared camera secret handle.
pub const MAX_SECRET_HANDLE_LEN: usize = 128;

/// Shortest poll interval accepted; a faster loop would hammer the camera for no benefit.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Longest poll interval accepted; a slower loop would make motion events uselessly late.
pub const MAX_POLL_INTERVAL: Duration = Duration::from_secs(60);

/// Poll interval used when none is configured.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Lower bound on the adapter-side timeout wrapping a backend call.
pub const MIN_BACKEND_TIMEOUT: Duration = Duration::from_secs(1);

/// Upper bound on the adapter-side timeout wrapping a backend call.
pub const MAX_BACKEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Startup bound used when none is configured.
///
/// It is deliberately independent of the poll interval and larger than
/// [`MAX_BACKEND_TIMEOUT`]: a startup probe may be several sequential round trips (the ONVIF
/// backend's probe is three), and a healthy but slow camera on a short poll interval must not
/// fail startup.
pub const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(45);

/// Shortest startup bound accepted.
pub const MIN_STARTUP_TIMEOUT: Duration = Duration::from_secs(1);

/// Longest startup bound accepted.
pub const MAX_STARTUP_TIMEOUT: Duration = Duration::from_secs(120);

/// Longest camera path accepted, in bytes.
pub const MAX_PATH_LEN: usize = 256;

/// Most path segments accepted (invariant 12 says "about 16 segments at most").
pub const MAX_PATH_SEGMENTS: usize = 16;

/// Longest error message this module will put on the bus or in a log line.
pub const MAX_ERROR_MESSAGE_LEN: usize = 200;

/// Configuration for one camera adapter instance.
///
/// This type never crosses the bus, so it deliberately does not derive `Serialize` /
/// `Deserialize`: it holds a live [`MediaSourceRegistry`] handle. Its `Debug` rendering is
/// safe because [`CameraAdapterConfig::validate`] refuses a proxy base that embeds credentials
/// and a secret handle that is not a short opaque token.
#[derive(Debug, Clone)]
pub struct CameraAdapterConfig {
    /// Name this camera's adapter runs as; its principal is `/adapters/<adapter_name>`.
    /// Defaults to [`ADAPTER_NAME`]. Every camera on one hub needs its own.
    pub adapter_name: String,
    /// The camera Thing's path, for example `/home/cameras/camera_1`.
    pub path: String,
    /// `wrath-media-proxy` source id for this camera, `[A-Za-z0-9_-]` and at most 64 characters.
    pub source_id: String,
    /// `wrath-media-proxy` origin, for example `http://127.0.0.1:8080`. Must be loopback.
    ///
    /// The manifest's egress rule is configurable
    /// ([`CameraAdapterConfig::egress_cidrs`]), so this origin is checked against the core rule
    /// that a camera adapter never dials a non-loopback media proxy, not against a fixed
    /// "declared egress" list.
    pub proxy_base: Url,
    /// How often the backend is polled; clamped to [`MIN_POLL_INTERVAL`]..=[`MAX_POLL_INTERVAL`].
    pub poll_interval: Duration,
    /// Bound on the whole startup probe and stream-source fetch;
    /// [`MIN_STARTUP_TIMEOUT`]..=[`MAX_STARTUP_TIMEOUT`], defaulting to
    /// [`DEFAULT_STARTUP_TIMEOUT`]. Independent of [`Self::poll_interval`].
    pub startup_timeout: Duration,
    /// Lifetime of a minted stream offer, in seconds.
    pub offer_ttl_secs: u64,
    /// Maximum number of outstanding stream offers across every requesting principal.
    ///
    /// Bounded exactly like the broker's own bound ([`MAX_OFFERS_LIMIT`]) and required to be at
    /// least twice [`Self::max_offers_per_principal`], so one principal can never fill the
    /// table.
    pub max_offers: usize,
    /// Maximum number of outstanding stream offers one requesting principal may hold.
    ///
    /// Bounded exactly like the broker's own bound ([`MAX_OFFERS_PER_PRINCIPAL_LIMIT`]) and at
    /// most half of [`Self::max_offers`].
    pub max_offers_per_principal: usize,
    /// When present, the camera's upstream is registered with the media proxy at startup.
    pub registry: Option<Arc<MediaSourceRegistry>>,
    /// Strictly-local CIDRs this adapter may dial; declared in the manifest as
    /// `EgressRule::LocalOnly`. Defaults to [`LOCAL_EGRESS_CIDRS`].
    ///
    /// Loopback is not enough for a camera on the LAN: such a camera needs its own CIDR here,
    /// because the manifest is what the capability-diff gate reviews and it must match what
    /// the backend actually dials. Every entry is validated with
    /// [`wrath_adapter_sdk::wrath_core::is_strictly_local_cidr`], so a public range can never be declared.
    pub egress_cidrs: Vec<String>,
    /// Opaque handle of the camera credential this adapter's backend holds, when it holds one.
    ///
    /// Declared in the manifest as `SecretMode::DirectLocalOnly`, which is what flags raw
    /// secret material at install and in the capability-diff gate. An
    /// ONVIF backend configured with a username and password MUST be paired with this
    /// declaration. The handle is an opaque name, never the credential itself.
    pub camera_secret_handle: Option<String>,
    /// Whether `detection@1` and `doorbell.ring@1` are kept in history: the hub's one rule,
    /// the same for every integration that reports them. Live only by default. See
    /// [`crate::schemas::camera_schemas_with_history`].
    pub event_history: CameraEventHistory,
}

impl CameraAdapterConfig {
    /// Builds a configuration with default timing and offer limits, then validates it.
    pub fn new(
        path: impl Into<String>,
        source_id: impl Into<String>,
        proxy_base: Url,
    ) -> CameraResult<Self> {
        let config = Self {
            adapter_name: ADAPTER_NAME.to_string(),
            path: path.into(),
            source_id: source_id.into(),
            proxy_base,
            poll_interval: DEFAULT_POLL_INTERVAL,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            offer_ttl_secs: DEFAULT_OFFER_TTL_SECS,
            max_offers: DEFAULT_MAX_OFFERS,
            max_offers_per_principal: DEFAULT_MAX_OFFERS_PER_PRINCIPAL,
            registry: None,
            egress_cidrs: LOCAL_EGRESS_CIDRS.iter().map(|c| c.to_string()).collect(),
            camera_secret_handle: None,
            event_history: CameraEventHistory::default(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Names the adapter this camera runs as, so several cameras can run side by side: each
    /// gets its own principal `/adapters/<name>`, its own grants and its own secrets.
    ///
    /// The name is 1 to [`MAX_ADAPTER_NAME_LEN`] bytes of `[A-Za-z0-9._-]`, and not `.` or `..`.
    pub fn with_adapter_name(mut self, name: impl Into<String>) -> CameraResult<Self> {
        let name = name.into();
        if !is_valid_adapter_name(&name) {
            return Err(adapter_name_error());
        }
        self.adapter_name = name;
        Ok(self)
    }

    /// The principal this camera's adapter runs as: `/adapters/<adapter_name>`.
    pub fn principal(&self) -> CameraResult<PrincipalId> {
        if !is_valid_adapter_name(&self.adapter_name) {
            return Err(adapter_name_error());
        }
        PrincipalId::new(format!("/adapters/{}", self.adapter_name)).map_err(CameraError::Core)
    }

    /// Sets the poll interval, clamping it to [`MIN_POLL_INTERVAL`]..=[`MAX_POLL_INTERVAL`].
    ///
    /// Clamping rather than failing keeps a caller that computed an interval from a
    /// user-supplied number from having to re-implement the bounds; a value outside the range
    /// is never silently widened beyond the documented maximum.
    pub fn with_poll_interval(mut self, interval: Duration) -> CameraResult<Self> {
        self.poll_interval = interval.clamp(MIN_POLL_INTERVAL, MAX_POLL_INTERVAL);
        Ok(self)
    }

    /// Sets the startup bound, rejecting anything outside
    /// [`MIN_STARTUP_TIMEOUT`]..=[`MAX_STARTUP_TIMEOUT`].
    ///
    /// The bound covers the whole startup probe plus the startup stream-source fetch, so a
    /// backend whose probe is several sequential round trips still has a realistic budget on a
    /// short poll interval.
    pub fn with_startup_timeout(mut self, timeout: Duration) -> CameraResult<Self> {
        if timeout < MIN_STARTUP_TIMEOUT || timeout > MAX_STARTUP_TIMEOUT {
            return Err(CameraError::InvalidConfig(format!(
                "startup_timeout must be between {MIN_STARTUP_TIMEOUT:?} and {MAX_STARTUP_TIMEOUT:?}"
            )));
        }
        self.startup_timeout = timeout;
        Ok(self)
    }

    /// Sets the offer lifetime, rejecting anything outside the broker's own bounds
    /// ([`MIN_OFFER_TTL_SECS`]..=[`MAX_OFFER_TTL_SECS`]).
    pub fn with_offer_ttl(mut self, ttl_secs: u64) -> CameraResult<Self> {
        if !(MIN_OFFER_TTL_SECS..=MAX_OFFER_TTL_SECS).contains(&ttl_secs) {
            return Err(CameraError::InvalidConfig(format!(
                "offer_ttl_secs must be {MIN_OFFER_TTL_SECS}..={MAX_OFFER_TTL_SECS}"
            )));
        }
        self.offer_ttl_secs = ttl_secs;
        Ok(self)
    }

    /// Sets the outstanding-offer cap, rejecting zero and anything above [`MAX_OFFERS_LIMIT`].
    ///
    /// Only this field's own range is checked here; the requirement that
    /// [`Self::max_offers_per_principal`] is at most half of it is checked by
    /// [`Self::validate`], which [`CameraAdapter::new`] always calls.
    pub fn with_max_offers(mut self, max_offers: usize) -> CameraResult<Self> {
        if max_offers == 0 || max_offers > MAX_OFFERS_LIMIT {
            return Err(CameraError::InvalidConfig(format!(
                "max_offers must be 1..={MAX_OFFERS_LIMIT}"
            )));
        }
        self.max_offers = max_offers;
        Ok(self)
    }

    /// Sets the per-requesting-principal outstanding-offer cap.
    ///
    /// Only this field's own range is checked here; [`Self::validate`] additionally requires it
    /// to be at most half of [`Self::max_offers`], so one principal can never fill the table
    /// and lock every other principal out.
    pub fn with_max_offers_per_principal(
        mut self,
        max_offers_per_principal: usize,
    ) -> CameraResult<Self> {
        if max_offers_per_principal == 0 || max_offers_per_principal > MAX_OFFERS_PER_PRINCIPAL_LIMIT
        {
            return Err(CameraError::InvalidConfig(format!(
                "max_offers_per_principal must be 1..={MAX_OFFERS_PER_PRINCIPAL_LIMIT}"
            )));
        }
        self.max_offers_per_principal = max_offers_per_principal;
        Ok(self)
    }

    /// Attaches the media-proxy registry the camera's upstream is registered with at startup.
    pub fn with_registry(mut self, registry: Arc<MediaSourceRegistry>) -> Self {
        self.registry = Some(registry);
        self
    }

    /// Replaces the declared egress CIDRs, validating every entry.
    ///
    /// Every entry must satisfy [`wrath_adapter_sdk::wrath_core::is_strictly_local_cidr`], so a public range, an
    /// over-broad prefix or a malformed string is refused. The list must not be empty: an
    /// adapter that declares no egress at all should be configured with no network backend.
    pub fn with_egress_cidrs<I, T>(mut self, cidrs: I) -> CameraResult<Self>
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        self.egress_cidrs = cidrs.into_iter().map(Into::into).collect();
        self.validate_egress()?;
        Ok(self)
    }

    /// Declares the opaque handle of the camera credential this adapter's backend holds.
    ///
    /// The handle must be a short opaque token: 1 to [`MAX_SECRET_HANDLE_LEN`] bytes of
    /// printable ASCII with no space and no control character. It is declared in the manifest
    /// as `SecretMode::DirectLocalOnly`, which is what flags raw secret material at install and
    /// in the capability-diff gate. An ONVIF backend configured with a
    /// username and password MUST be paired with this declaration; the handle is a name, never
    /// the credential itself.
    pub fn with_camera_secret_handle(mut self, handle: impl Into<String>) -> CameraResult<Self> {
        let handle = handle.into();
        if !is_valid_secret_handle(&handle) {
            return Err(CameraError::InvalidConfig(format!(
                "camera_secret_handle must be 1 to {MAX_SECRET_HANDLE_LEN} bytes of printable ASCII with no space and no control character"
            )));
        }
        self.camera_secret_handle = Some(handle);
        Ok(self)
    }

    /// Follows the hub's rule for whether detections and doorbell rings are kept in history.
    ///
    /// Live only (the default) registers both `ephemeral`: no `Storage` and no `Agent`
    /// subscriber can receive them, whatever grants exist. The hub passes the same rule to
    /// every integration that reports them, so their definitions never differ.
    pub fn with_event_history(mut self, history: CameraEventHistory) -> Self {
        self.event_history = history;
        self
    }

    /// Returns the [`EgressPolicy`] a backend built for this adapter must use.
    ///
    /// It is derived from the **same** [`CameraAdapterConfig::egress_cidrs`] the manifest
    /// declares, so a backend cannot dial wider than the manifest says. A backend built with
    /// any other policy must be a subset of this rule.
    pub fn egress_policy(&self) -> EgressPolicy {
        EgressPolicy::from_rule(EgressRule::LocalOnly {
            cidrs: self.egress_cidrs.clone(),
        })
    }

    /// Validates the declared egress CIDRs, failing closed.
    ///
    /// The message never echoes the operator's string: a misconfigured value may be a real
    /// network address, and no error from this crate may carry one.
    fn validate_egress(&self) -> CameraResult<()> {
        if self.egress_cidrs.is_empty() {
            return Err(CameraError::InvalidConfig(
                "egress_cidrs must name at least one strictly local CIDR".to_string(),
            ));
        }
        for cidr in &self.egress_cidrs {
            if !is_strictly_local_cidr(cidr) {
                return Err(CameraError::InvalidConfig(
                    "an egress CIDR is not a strictly local range".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Validates every field, failing closed with [`CameraError::InvalidConfig`].
    ///
    /// A value assigned directly to a public field is checked here as well, so the bounds
    /// cannot be bypassed by skipping the builder methods. The offer bounds are exactly the
    /// broker's ([`crate::stream::StreamBrokerConfig::validate`]), so a configuration this
    /// accepts is never rejected later by the broker.
    pub fn validate(&self) -> CameraResult<()> {
        if !is_valid_adapter_name(&self.adapter_name) {
            return Err(adapter_name_error());
        }
        validate_thing_path(&self.path)?;

        if !is_valid_source_id(&self.source_id) {
            return Err(CameraError::InvalidConfig(
                "source_id must be 1 to 64 ASCII characters of [A-Za-z0-9_-]".to_string(),
            ));
        }

        if !matches!(self.proxy_base.scheme(), "http" | "https") {
            return Err(CameraError::InvalidConfig(
                "proxy_base must use the http or https scheme".to_string(),
            ));
        }
        if !self.proxy_base.username().is_empty() || self.proxy_base.password().is_some() {
            return Err(CameraError::InvalidConfig(
                "proxy_base must not embed credentials".to_string(),
            ));
        }
        let Some(host) = self.proxy_base.host_str() else {
            return Err(CameraError::InvalidConfig(
                "proxy_base must have a host".to_string(),
            ));
        };
        if !is_loopback_host(host) {
            return Err(CameraError::InvalidConfig(
                "proxy_base must point at loopback; the media proxy is a local service and the adapter's configurable egress never covers a remote one"
                    .to_string(),
            ));
        }

        if self.poll_interval < MIN_POLL_INTERVAL || self.poll_interval > MAX_POLL_INTERVAL {
            return Err(CameraError::InvalidConfig(format!(
                "poll_interval must be between {MIN_POLL_INTERVAL:?} and {MAX_POLL_INTERVAL:?}"
            )));
        }
        if self.startup_timeout < MIN_STARTUP_TIMEOUT || self.startup_timeout > MAX_STARTUP_TIMEOUT
        {
            return Err(CameraError::InvalidConfig(format!(
                "startup_timeout must be between {MIN_STARTUP_TIMEOUT:?} and {MAX_STARTUP_TIMEOUT:?}"
            )));
        }
        if !(MIN_OFFER_TTL_SECS..=MAX_OFFER_TTL_SECS).contains(&self.offer_ttl_secs) {
            return Err(CameraError::InvalidConfig(format!(
                "offer_ttl_secs must be {MIN_OFFER_TTL_SECS}..={MAX_OFFER_TTL_SECS}"
            )));
        }
        if self.max_offers == 0 || self.max_offers > MAX_OFFERS_LIMIT {
            return Err(CameraError::InvalidConfig(format!(
                "max_offers must be 1..={MAX_OFFERS_LIMIT}"
            )));
        }
        if self.max_offers_per_principal == 0
            || self.max_offers_per_principal > MAX_OFFERS_PER_PRINCIPAL_LIMIT
        {
            return Err(CameraError::InvalidConfig(format!(
                "max_offers_per_principal must be 1..={MAX_OFFERS_PER_PRINCIPAL_LIMIT}"
            )));
        }
        if self.max_offers_per_principal.saturating_mul(2) > self.max_offers {
            return Err(CameraError::InvalidConfig(
                "max_offers_per_principal must be at most half of max_offers, so one principal can never fill the offer table"
                    .to_string(),
            ));
        }

        self.validate_egress()?;

        if let Some(handle) = self.camera_secret_handle.as_deref() {
            if !is_valid_secret_handle(handle) {
                return Err(CameraError::InvalidConfig(format!(
                    "camera_secret_handle must be 1 to {MAX_SECRET_HANDLE_LEN} bytes of printable ASCII with no space and no control character"
                )));
            }
        }

        Ok(())
    }

    /// Returns the tree this adapter owns: its camera path, and anything mounted beneath it.
    ///
    /// The adapter serves exactly one camera Thing, so it claims no wider tree: the SDK derives
    /// every Emit and Receive grant from this prefix, which means a sibling Thing under the
    /// same parent (for example another camera at `/home/cameras/camera_2`) is not covered by
    /// this adapter's grants and its requests are never routed here.
    pub fn owned_prefix(&self) -> CameraResult<String> {
        let parsed = validate_thing_path(&self.path)?;
        Ok(parsed.as_str().to_string())
    }
}

#[derive(Default)]
enum CameraLifecycle {
    #[default]
    Unprobed,
    Up {
        capabilities: CameraCapabilities,
        stream_source: BackendStreamSource,
    },
    Degraded {
        capabilities: CameraCapabilities,
        stream_source: BackendStreamSource,
        failures: NonZeroU32,
    },
}

impl CameraLifecycle {
    fn probe(&self) -> Option<(&CameraCapabilities, &BackendStreamSource)> {
        match self {
            Self::Unprobed => None,
            Self::Up {
                capabilities,
                stream_source,
            }
            | Self::Degraded {
                capabilities,
                stream_source,
                ..
            } => Some((capabilities, stream_source)),
        }
    }

    fn failures(&self) -> u32 {
        match self {
            Self::Degraded { failures, .. } => failures.get(),
            _ => 0,
        }
    }

    // Derive the threshold crossing. Bus acknowledgement is independent: an emit can fail.
    fn availability_down(&self) -> bool {
        self.failures() >= AVAILABILITY_FAILURE_THRESHOLD
    }

    fn failed(&mut self) {
        *self = match std::mem::take(self) {
            Self::Unprobed => Self::Unprobed,
            Self::Up {
                capabilities,
                stream_source,
            } => Self::Degraded {
                capabilities,
                stream_source,
                failures: NonZeroU32::MIN,
            },
            Self::Degraded {
                capabilities,
                stream_source,
                failures,
            } => Self::Degraded {
                capabilities,
                stream_source,
                failures: failures.saturating_add(1),
            },
        };
    }

    fn recovered(&mut self) {
        *self = match std::mem::take(self) {
            Self::Degraded { capabilities, stream_source, .. } => Self::Up {
                capabilities,
                stream_source,
            },
            unchanged => unchanged,
        };
    }
}

#[derive(Default)]
struct CameraSnapshot {
    lifecycle: CameraLifecycle,
    // The last acknowledged bus fact, including outages before the first successful probe.
    published_down: bool,
}

/// Shared state handed to every hook and request handler of one camera adapter.
///
/// It never crosses the bus and holds no serializable payload, so it derives nothing beyond a
/// redacting [`fmt::Debug`]: the backend may hold an ONVIF device credential, and that must
/// never reach a log line.
pub struct CameraState {
    /// The protocol backend this camera is driven through.
    pub backend: Arc<dyn CameraBackend>,
    /// Bounded table of outstanding stream offers.
    pub broker: Arc<StreamBroker>,
    /// Media-proxy registry, when the camera's upstream is registered at startup.
    pub registry: Option<Arc<MediaSourceRegistry>>,
    /// Path of the camera Thing this adapter serves. A request targeting anything else is
    /// refused with `not_this_camera`.
    pub camera_path: String,
    /// `wrath-media-proxy` source id this camera's upstream is registered under.
    pub source_id: String,
    // LOCK-JUSTIFICATION: synchronous SDK request hooks read the poll owner's cached probe.
    snapshot: RwLock<CameraSnapshot>,
    /// Poll interval, clamped again at the loop so the bound holds whatever the config said.
    pub poll_interval: Duration,
    /// Bound on the startup probe and startup stream-source fetch.
    pub startup_timeout: Duration,
}

impl fmt::Debug for CameraState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (probed, failures, published_down) = {
            let snapshot = self.snapshot.read();
            (
                snapshot.lifecycle.probe().is_some(),
                snapshot.lifecycle.failures(),
                snapshot.published_down,
            )
        };
        f.debug_struct("CameraState")
            .field("backend", &self.backend.name())
            .field("offers_in_flight", &self.broker.len())
            .field(
                "registry",
                &self.registry.as_ref().map(|_| "[media source registry]"),
            )
            .field("camera_path", &self.camera_path)
            .field("source_id", &self.source_id)
            .field("capabilities_probed", &probed)
            .field("stream_source_cached", &probed)
            .field("consecutive_poll_failures", &failures)
            .field("availability_down", &published_down)
            .field("poll_interval", &self.poll_interval)
            .field("startup_timeout", &self.startup_timeout)
            .finish()
    }
}

/// A validated camera adapter ready to be turned into an [`AdapterApp`].
pub struct CameraAdapter {
    config: CameraAdapterConfig,
    backend: Arc<dyn CameraBackend>,
    broker: Arc<StreamBroker>,
}

impl fmt::Debug for CameraAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CameraAdapter")
            .field("config", &self.config)
            .field("backend", &self.backend.name())
            .field("offers_in_flight", &self.broker.len())
            .finish()
    }
}

impl CameraAdapter {
    /// Validates `config`, checks it against what `backend` says it does, and builds the stream
    /// broker for this camera.
    ///
    /// Two pairings between the manifest and the backend are enforced here rather than left to
    /// documentation:
    ///
    /// - **Egress.** A backend that reports [`CameraBackend::egress_rule`] must report a rule
    ///   that is a subset of the manifest rule derived from
    ///   [`CameraAdapterConfig::egress_cidrs`] — the intersection must equal the backend's own
    ///   rule. A backend that reports `None` or [`EgressRule::None`] makes no network egress and
    ///   is always accepted.
    /// - **Secrets.** A backend whose [`CameraBackend::holds_direct_secret`] is `true` holds raw
    ///   secret material, so [`CameraAdapterConfig::camera_secret_handle`] must be declared;
    ///   otherwise the manifest would not flag `secret_mode: direct`.
    ///
    /// Neither refusal message names a CIDR, a host or any credential.
    pub fn new(
        config: CameraAdapterConfig,
        backend: Arc<dyn CameraBackend>,
    ) -> CameraResult<Self> {
        config.validate()?;

        let manifest_rule = EgressRule::LocalOnly {
            cidrs: config.egress_cidrs.clone(),
        };
        if let Some(backend_rule) = backend.egress_rule() {
            if !matches!(backend_rule, EgressRule::None) {
                let subset = matches!(
                    backend_rule.intersect(&manifest_rule),
                    Some(ref intersection) if *intersection == backend_rule
                );
                if !subset {
                    return Err(CameraError::InvalidConfig(
                        "the camera backend may dial wider than this adapter's declared egress, so the manifest would under-declare what it can reach"
                            .to_string(),
                    ));
                }
            }
        }
        if backend.holds_direct_secret() && config.camera_secret_handle.is_none() {
            return Err(CameraError::InvalidConfig(
                "the camera backend holds a device credential, so camera_secret_handle must be declared for the manifest to flag the raw secret material"
                    .to_string(),
            ));
        }

        let mut broker_config =
            StreamBrokerConfig::new(config.proxy_base.clone(), config.source_id.clone())?;
        broker_config.default_ttl_secs = config.offer_ttl_secs;
        broker_config.max_ttl_secs = MAX_OFFER_TTL_SECS;
        broker_config.max_offers = config.max_offers;
        broker_config.max_offers_per_principal = config.max_offers_per_principal;
        broker_config.validate()?;
        let broker = StreamBroker::new(broker_config)?;

        Ok(Self {
            config,
            backend,
            broker: Arc::new(broker),
        })
    }

    /// Returns the shared stream broker, so a gateway can redeem offers in process.
    ///
    /// A handle is redeemable only by the principal that requested it; see
    /// [`crate::stream`].
    pub fn broker(&self) -> Arc<StreamBroker> {
        Arc::clone(&self.broker)
    }

    /// Returns the validated configuration.
    pub fn config(&self) -> &CameraAdapterConfig {
        &self.config
    }

    /// Builds the runnable [`AdapterApp`].
    ///
    /// The app registers the camera schemas plus `availability@1`, mounts one Thing, answers
    /// `camera.stream.request@1` and `ptz.request@1` **on the camera's exact path**, probes the
    /// backend before signalling readiness and then polls it until shutdown.
    ///
    /// Every handler route and the `media.stream@1` `Receive` grant are registered on the exact
    /// camera path rather than on a parent glob, and each handler additionally refuses any
    /// request whose [`wrath_adapter_sdk::wrath_core::ThingId`] is not the mounted camera Thing's. A request
    /// addressed to a sibling Thing under the same parent therefore never reaches this adapter's
    /// backend and never mints an offer scoped to that Thing.
    ///
    /// The manifest declares the egress and secret capabilities from the configuration, so
    /// what the capability-diff gate reviews is exactly what the adapter may do: the egress
    /// rule is [`CameraAdapterConfig::egress_cidrs`], and `SecretMode::DirectLocalOnly` is
    /// declared when [`CameraAdapterConfig::camera_secret_handle`] is set.
    pub fn build(self) -> CameraResult<AdapterApp<CameraState>> {
        let owned_prefix = self.config.owned_prefix()?;
        let camera_path = Path::new(owned_prefix.as_str()).map_err(CameraError::Core)?;
        // An exact-path glob: it matches this camera's path and nothing else, so the bus never
        // routes a sibling Thing's request to these handlers.
        let request_glob = PathGlob::new(owned_prefix.as_str()).map_err(CameraError::Core)?;

        let emitted: Vec<SchemaName> = vec![
            camera_info(),
            camera_stream_offer(),
            motion(),
            detection(),
            doorbell_ring(),
            ptz_response(),
            availability(),
        ];
        let accepted: Vec<SchemaName> = vec![camera_stream_request(), ptz_request()];

        let state = CameraState {
            backend: Arc::clone(&self.backend),
            broker: Arc::clone(&self.broker),
            registry: self.config.registry.clone(),
            camera_path: owned_prefix.clone(),
            source_id: self.config.source_id.clone(),
            snapshot: RwLock::default(),
            poll_interval: self.config.poll_interval,
            startup_timeout: self.config.startup_timeout,
        };

        let principal = self.config.principal()?;
        let mut builder = AdapterApp::builder(self.config.adapter_name.as_str(), owned_prefix.as_str())
            .map_err(CameraError::Sdk)?
            .version(env!("CARGO_PKG_VERSION"))
            // The manifest's egress rule and the policy a backend must use come from the same
            // list, so the capability-diff gate sees exactly what the adapter may dial.
            .egress_local_only(self.config.egress_cidrs.clone())
            .register_schemas(camera_schemas_with_history(self.config.event_history))
            .register_schema(availability_schema())
            .emit_schemas(emitted.clone())
            .accept_schemas(accepted.clone())
            .mount_thing(self.config.path.as_str(), emitted, accepted)
            .map_err(CameraError::Sdk)?
            // A stream offer mints a capability token for THIS adapter's principal, and
            // `wrath-media-proxy` re-checks a live `Receive` grant for that principal on the
            // camera Thing for the whole session (Invariant 10). Without this grant every
            // offer would be minted and then refused at the proxy, so the adapter declares
            // exactly the one schema it needs to receive, on exactly the one path it serves.
            // `follow_new` is set because the adapter mounts its own Thing after its grants
            // are installed, and an `ExactPath` grant would otherwise downgrade to `Ask`.
            .grant(
                Grant::new(
                    principal,
                    BusAction::Receive,
                    GrantTarget::ExactPath(camera_path),
                    SchemaPattern::Exact(media_stream_schema_name()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                )
                .with_follow_new(true),
            )
            .with_state(state);

        if let Some(handle) = self.config.camera_secret_handle.clone() {
            // Decision 6: raw secret material must be declared `secret_mode: direct` so it is
            // flagged at install and in the capability-diff gate.
            builder = builder.secret_direct_local(handle);
        }

        // Raw JSON handlers on a schema *family* pattern: `on_request_typed` would add `Emit`
        // grants for the two request schemas on the owned prefix, and this adapter never emits
        // them (it answers with an offer, a PTZ response or adapter.error@1).
        builder = builder
            .on_request_json(
                request_glob.as_str(),
                SchemaPattern::Family(camera_stream_request().family().to_string()),
                |req: RequestContext<CameraState>| async move { handle_stream_request(req).await },
            )
            .map_err(CameraError::Sdk)?;

        builder = builder
            .on_request_json(
                request_glob.as_str(),
                SchemaPattern::Family(ptz_request().family().to_string()),
                |req: RequestContext<CameraState>| async move { handle_ptz_request(req).await },
            )
            .map_err(CameraError::Sdk)?;

        let init_path = self.config.path.clone();
        let init_source_id = self.config.source_id.clone();
        builder = builder.on_init(move |rt: AdapterRuntime<CameraState>| {
            let path = init_path.clone();
            let source_id = init_source_id.clone();
            async move { initialize(rt, path, source_id).await }
        });

        let run_path = self.config.path.clone();
        let run_source_id = self.config.source_id.clone();
        builder = builder.on_run(move |rt: AdapterRuntime<CameraState>| {
            let path = run_path.clone();
            let source_id = run_source_id.clone();
            async move { poll_loop(rt, path, source_id).await }
        });

        builder.build().map_err(CameraError::Sdk)
    }
}

/// Startup hook: resets what a previous run left behind, then tries to bring the camera up.
///
/// A camera that does not answer does **not** fail startup. The hub watches every camera
/// adapter of the integration together, so one failed adapter would stop every other camera
/// of the home. Instead the camera reads as down with the reason (`availability@1` and the
/// adapter's connection health), nothing it has not seen is published, and the poll loop tries
/// again on every tick. The probe and the stream-source call are each wrapped in the
/// adapter-side startup timeout ([`CameraState::startup_timeout`]), and every await is raced
/// against shutdown.
///
/// The shared availability state is reset first: `CameraState` outlives a single run, so a
/// restart must not inherit a stuck `down` flag or a stale cached source or capability set from
/// the previous generation.
async fn initialize(
    rt: AdapterRuntime<CameraState>,
    path: String,
    source_id: String,
) -> SdkResult<()> {
    let state = rt.state();

    // A restarted adapter must not report a previous generation's availability or serve a
    // previous generation's upstream.
    *state.snapshot.write() = CameraSnapshot::default();

    try_bring_up(&rt, path.as_str(), source_id.as_str()).await;
    Ok(())
}

/// Tries once to bring the camera up and reports the outcome: connected, or not connected
/// with the reason (and `availability@1` down, once). Returns `true` when the camera is up.
async fn try_bring_up(rt: &AdapterRuntime<CameraState>, path: &str, source_id: &str) -> bool {
    match bring_up(rt, path, source_id).await {
        Ok(BringUp::Up) => {
            rt.connected();
            true
        }
        Ok(BringUp::ShuttingDown) => false,
        Err(err) => {
            let reason = health_reason(&err);
            tracing::warn!(
                error = %safe_message(&err),
                "the camera could not be reached; trying again on the next tick"
            );
            rt.not_connected(reason.as_str());
            report_down(rt.state(), rt, path, reason);
            false
        }
    }
}

/// What one attempt to bring the camera up ended with, short of an error.
enum BringUp {
    /// The camera answered: its info, stream source and `availability@1` up are published.
    Up,
    /// The adapter is shutting down; nothing was published.
    ShuttingDown,
}

/// Probes the camera, caches its stream source, registers the upstream source, then publishes
/// the retained camera info and `availability@1` with `status: "up"`.
///
/// Nothing is published unless every step succeeded, so a camera that was never reached never
/// advertises capabilities or a stream it does not have.
async fn bring_up(
    rt: &AdapterRuntime<CameraState>,
    path: &str,
    source_id: &str,
) -> CameraResult<BringUp> {
    let state = rt.state();
    let bound = state.startup_timeout;

    let Some(capabilities) = bounded_camera_call(rt, bound, state.backend.probe()).await else {
        return Ok(BringUp::ShuttingDown);
    };
    let capabilities = capabilities?;
    capabilities.validate()?;

    let thing = rt.thing(path).ok_or_else(|| CameraError::Backend {
        backend: state.backend.name().to_string(),
        message: "the camera Thing is not mounted under this adapter".to_string(),
    })?;

    // The upstream is fetched here and cached, so no camera.stream.request@1 ever costs an
    // authenticated round trip to the camera. Only the poll loop refreshes it later.
    let Some(upstream) = bounded_camera_call(rt, bound, state.backend.stream_source()).await
    else {
        return Ok(BringUp::ShuttingDown);
    };
    let upstream = upstream?;

    if let Some(registry) = state.registry.as_ref() {
        let source = upstream.to_media_source(source_id, thing.id(), thing.path())?;
        // A previous attempt may have registered the source before a later step failed.
        registry.unregister_source(source_id);
        registry
            .register_source(source)
            .await
            // The proxy's own messages are deliberately generic and carry no URL or header.
            .map_err(|err| CameraError::SourceRejected(err.to_string()))?;
    }

    let info = capabilities.to_info(state.backend.name(), monotonic_utc_now())?;

    let payload = serde_json::to_value(&info)
        .map_err(|err| CameraError::InvalidPayload(err.to_string()))?;
    publish_probe(&state.snapshot, capabilities, upstream, || {
        thing.emit(camera_info(), payload)?;
        emit_availability(&thing, &Availability::up())
    })?;
    Ok(BringUp::Up)
}

/// Either fact can trigger an immediate stream request. Make the probe visible before
/// publishing, keeping the last acknowledged availability until both emits succeed.
fn publish_probe(
    snapshot: &RwLock<CameraSnapshot>,
    capabilities: CameraCapabilities,
    stream_source: BackendStreamSource,
    publish: impl FnOnce() -> SdkResult<()>,
) -> SdkResult<()> {
    let previous = std::mem::replace(
        &mut snapshot.write().lifecycle,
        CameraLifecycle::Up {
            capabilities,
            stream_source,
        },
    );
    if let Err(err) = publish() {
        snapshot.write().lifecycle = previous;
        return Err(err);
    }
    snapshot.write().published_down = false;
    Ok(())
}

/// Runs one backend call under `bound`, racing it against shutdown. `None` means shutdown came
/// first; a timeout is a backend error in plain words.
async fn bounded_camera_call<T, F>(
    rt: &AdapterRuntime<CameraState>,
    bound: Duration,
    future: F,
) -> Option<CameraResult<T>>
where
    F: std::future::Future<Output = CameraResult<T>>,
{
    let mut shutdown = rt.shutdown();
    tokio::select! {
        biased;
        changed = shutdown.changed() => {
            let _ = changed;
            None
        }
        result = tokio::time::timeout(bound, future) => Some(match result {
            Ok(outcome) => outcome,
            Err(_) => Err(CameraError::Backend {
                backend: rt.state().backend.name().to_string(),
                message: "the camera did not answer in time (timeout)".to_string(),
            }),
        }),
    }
}

/// Says the camera is down, with `reason`, unless that was already said.
fn report_down(state: &CameraState, rt: &AdapterRuntime<CameraState>, path: &str, reason: String) {
    if state.snapshot.read().published_down {
        return;
    }
    let Some(thing) = rt.thing(path) else {
        return;
    };
    match emit_availability(&thing, &Availability::down(reason)) {
        Ok(()) => state.snapshot.write().published_down = true,
        Err(err) => tracing::warn!(error = %err, "Could not say that the camera stopped answering"),
    }
}

/// Why the camera is not working, in words a person can act on, for the camera's own health
/// and `availability@1`. Never names an address or a credential.
fn health_reason(err: &CameraError) -> String {
    let reason = match err {
        CameraError::Backend { message, .. } => message.clone(),
        CameraError::Unsupported(message) if message.contains("credentials") => {
            "the camera refused the saved user name or password (unauthorized)".to_string()
        }
        CameraError::EgressDenied(_) => {
            "the camera's address is outside the addresses saved for it".to_string()
        }
        other => other.to_string(),
    };
    sanitize_message(&reason)
}

/// Refuses a request that does not target this adapter's camera Thing.
///
/// The handler routes are already registered on the camera's exact path, so this is the second
/// line of defence: it also catches a path whose mounted [`wrath_adapter_sdk::wrath_core::ThingId`] is no longer the
/// one this adapter mounted (for example after an explicit hardware replacement), which would
/// otherwise mint an offer scoped to a Thing this adapter does not serve.
fn ensure_this_camera(req: &RequestContext<CameraState>) -> SdkResult<wrath_adapter_sdk::ThingHandle> {
    let state = req.state();
    if req.path().as_str() != state.camera_path {
        return Err(SdkError::handler(
            "not_this_camera",
            "this request does not target the camera Thing this adapter serves",
        ));
    }
    let Some(thing) = req.runtime.thing(state.camera_path.as_str()) else {
        return Err(SdkError::handler(
            "thing_not_mounted",
            "the camera Thing is not mounted under this adapter",
        ));
    };
    if req.thing_id() != thing.id() {
        return Err(SdkError::handler(
            "not_this_camera",
            "this request does not target the camera Thing this adapter serves",
        ));
    }
    Ok(thing)
}

/// Reads a `camera.stream.request@1` payload, refusing anything this adapter cannot accept.
fn parse_stream_request(req: &RequestContext<CameraState>) -> SdkResult<StreamRequest> {
    serde_json::from_value::<StreamRequest>(req.payload().clone()).map_err(|err| {
        SdkError::handler(
            "invalid_stream_request",
            sanitize_message(&format!("the stream request payload was refused: {err}")),
        )
    })
}

/// Reads a `ptz.request@1` payload, refusing anything this adapter cannot accept.
fn parse_ptz_request(req: &RequestContext<CameraState>) -> SdkResult<PtzRequest> {
    serde_json::from_value::<PtzRequest>(req.payload().clone()).map_err(|err| {
        SdkError::handler(
            "invalid_ptz_request",
            sanitize_message(&format!("the PTZ request payload was refused: {err}")),
        )
    })
}

/// Answers `camera.stream.request@1` with a `camera.stream.offer@1` carrying a handle id.
///
/// The offer is bound to the requesting principal ([`StreamBroker::mint_offer`] takes it), so
/// no other principal can redeem the handle. The stream kind comes from the cached upstream
/// source, never from the caller and never from a fresh camera round trip: a request that finds
/// the cache empty is refused, because only the poll loop refreshes it.
async fn handle_stream_request(req: RequestContext<CameraState>) -> SdkResult<HandlerResponse> {
    let request = parse_stream_request(&req)?;
    request
        .validate()
        .map_err(|err| SdkError::handler("invalid_stream_request", safe_message(&err)))?;
    ensure_this_camera(&req)?;

    let state = req.state();
    let thing_id = req.thing_id();
    let requester = req.emitter().clone();

    // The kind comes from the backend, never from the caller: a client may not choose how the
    // proxy will frame the upstream body. The source is cached by the startup hook and refreshed
    // by the poll loop only, so a request handler never dials the camera.
    let cached = state
        .snapshot
        .read()
        .lifecycle
        .probe()
        .map(|(_, source)| source.clone());
    let Some(upstream) = cached else {
        return Err(SdkError::handler(
            "stream_source_unavailable",
            "this camera's stream source is not available right now; the poll loop refreshes it",
        ));
    };

    let offer = state
        .broker
        .mint_offer(
            req.runtime.ctx(),
            &requester,
            thing_id,
            upstream.kind,
            request.ttl_secs,
        )
        .map_err(|err| sdk_error("stream_offer_failed", &err))?;
    offer
        .validate()
        .map_err(|err| sdk_error("invalid_stream_offer", &err))?;

    // The offer holds a handle id, a source id, a proxy path, a grant epoch and an expiry.
    // No token, no bearer and no upstream URL ever leaves this handler.
    let payload = serde_json::to_value(&offer)?;
    Ok(HandlerResponse::with_schema(camera_stream_offer(), payload))
}

/// Answers `ptz.request@1` with a `ptz.response@1` describing what the camera applied.
///
/// The backend call is wrapped in the adapter-side timeout derived from the poll interval, so a
/// hanging camera cannot hold a request handler (and its concurrency permit) open.
async fn handle_ptz_request(req: RequestContext<CameraState>) -> SdkResult<HandlerResponse> {
    let request = parse_ptz_request(&req)?;
    request
        .validate()
        .map_err(|err| SdkError::handler("invalid_ptz_request", safe_message(&err)))?;
    ensure_this_camera(&req)?;

    let state = req.state();

    let ptz_supported = state
        .snapshot
        .read()
        .lifecycle
        .probe()
        .map(|(cap, _)| cap.ptz);
    let Some(ptz_supported) = ptz_supported else {
        return Err(SdkError::handler(
            "ptz_unavailable",
            "this camera's capabilities are not known yet",
        ));
    };
    if !ptz_supported {
        return Err(SdkError::handler(
            "ptz_unsupported",
            "this camera does not support PTZ",
        ));
    }

    let command = PtzCommand::from_request(&request)
        .map_err(|err| SdkError::handler("invalid_ptz_request", safe_message(&err)))?;
    command
        .validate()
        .map_err(|err| SdkError::handler("invalid_ptz_request", safe_message(&err)))?;

    let bound = backend_timeout(state.poll_interval);
    let outcome = match tokio::time::timeout(bound, state.backend.ptz(&command)).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(err)) => return Err(SdkError::handler("ptz_failed", safe_message(&err))),
        Err(_) => {
            return Err(SdkError::handler(
                "ptz_failed",
                "the camera backend did not answer the PTZ command within the adapter timeout",
            ))
        }
    };

    let response = command.to_response(outcome.applied_at);
    let payload = serde_json::to_value(&response)?;
    Ok(HandlerResponse::with_schema(ptz_response(), payload))
}

/// Poll loop: one tick, one backend poll, at most [`MAX_EVENTS_PER_POLL`] emitted Facts.
///
/// Every await is raced against shutdown, so a stop is honoured within one poll, and the poll
/// itself is wrapped in the adapter-side backend timeout so a hanging backend cannot stall
/// event emission or offer pruning. A failed poll (a backend error or a timeout) is logged,
/// counted, and retried on the next tick; a failing event is skipped, never partially emitted.
/// After [`AVAILABILITY_FAILURE_THRESHOLD`] consecutive failures the camera is reported
/// `down` through `availability@1`. The first successful poll afterwards reports `up` again and
/// refreshes the cached stream source, re-registering it with the media proxy when the upstream
/// changed. A camera that has not answered since start is not polled: each tick tries to bring
/// it up instead.
async fn poll_loop(rt: AdapterRuntime<CameraState>, path: String, source_id: String) -> SdkResult<()> {
    let state = rt.state();
    let mut shutdown = rt.shutdown();

    let interval = state
        .poll_interval
        .clamp(MIN_POLL_INTERVAL, MAX_POLL_INTERVAL);
    let bound = backend_timeout(interval);
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {}
        }
        if *shutdown.borrow() {
            break;
        }

        let pruned = state.broker.prune_expired(Utc::now());
        if pruned > 0 {
            tracing::debug!(pruned, "pruned expired camera stream offers");
        }

        let reached = state.snapshot.read().lifecycle.probe().is_some();
        if !reached {
            try_bring_up(&rt, path.as_str(), source_id.as_str()).await;
            continue;
        }

        let polled = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            result = tokio::time::timeout(bound, state.backend.poll_events()) => match result {
                Ok(inner) => inner,
                Err(_) => Err(CameraError::Backend {
                    backend: state.backend.name().to_string(),
                    message: "the camera did not answer in time (timeout)".to_string(),
                }),
            },
        };

        let events = match polled {
            Ok(events) => events,
            Err(err) => {
                tracing::warn!(
                    error = %safe_message(&err),
                    "camera poll failed; retrying on the next tick"
                );
                let reason = health_reason(&err);
                rt.not_connected(reason.as_str());
                record_poll_failure(state, &rt, path.as_str(), reason);
                continue;
            }
        };

        state.snapshot.write().lifecycle.recovered();
        rt.connected();
        // The flag is only cleared once the `up` event is on the bus, so a failed emit leaves
        // the flag and the retained state agreeing and the next tick retries.
        if state.snapshot.read().published_down {
            if let Some(thing) = rt.thing(path.as_str()) {
                match emit_availability(&thing, &Availability::up()) {
                    Ok(()) => state.snapshot.write().published_down = false,
                    Err(err) => {
                        tracing::warn!(error = %err, "Could not say that the camera answers again")
                    }
                }
            }
        }

        refresh_stream_source(state, &rt, path.as_str(), bound).await;

        let Some(thing) = rt.thing(path.as_str()) else {
            tracing::warn!("The camera is not set up in the hub; skipping this check");
            continue;
        };

        if events.len() > MAX_EVENTS_PER_POLL {
            tracing::warn!(
                received = events.len(),
                cap = MAX_EVENTS_PER_POLL,
                "The camera reported more events at once than the hub takes; the rest were dropped"
            );
        }

        for event in events.into_iter().take(MAX_EVENTS_PER_POLL) {
            if let Err(err) = event.validate() {
                tracing::warn!(
                    error = %safe_message(&err),
                    "skipping an invalid camera event"
                );
                continue;
            }
            let schema = event.schema();
            let payload = match event.payload() {
                Ok(payload) => payload,
                Err(err) => {
                    tracing::warn!(
                        error = %safe_message(&err),
                        "Skipped a camera event the hub could not read"
                    );
                    continue;
                }
            };
            if let Err(err) = thing.emit(schema, payload) {
                tracing::warn!(error = %err, "Could not publish a camera event");
            }
        }
    }

    Ok(())
}

/// Refreshes the cached stream source from the poll loop, re-registering it when it changed.
///
/// This is the only place outside startup that asks the backend for its upstream, and it runs
/// at most once per tick under the adapter-side timeout. When the refreshed upstream differs
/// from the cached one, the media-proxy source is replaced (unregister, then register) so the
/// proxy stops serving the old origin; a failure here is logged and retried on the next tick
/// rather than failing the poll.
async fn refresh_stream_source(
    state: &CameraState,
    rt: &AdapterRuntime<CameraState>,
    path: &str,
    bound: Duration,
) {
    let refreshed = match bounded_backend_call(
        rt,
        bound,
        "stream_source_failed",
        "the camera backend did not answer the stream source request within the adapter timeout",
        state.backend.stream_source(),
    )
    .await
    {
        Some(Ok(upstream)) => upstream,
        Some(Err(err)) => {
            tracing::debug!(error = %err, "could not refresh the cached camera stream source");
            return;
        }
        None => return,
    };

    let unchanged = state
        .snapshot
        .read()
        .lifecycle
        .probe()
        .is_some_and(|(_, current)| sources_match(current, &refreshed));
    if unchanged {
        return;
    }

    if let Some(registry) = state.registry.as_ref() {
        let Some(thing) = rt.thing(path) else {
            return;
        };
        let source = match refreshed.to_media_source(state.source_id.as_str(), thing.id(), thing.path())
        {
            Ok(source) => source,
            Err(err) => {
                tracing::warn!(error = %safe_message(&err), "the refreshed stream source was refused");
                return;
            }
        };
        // The registry refuses a duplicate id, so the previous registration is replaced. That
        // tears down any live stream on the old origin, which is the intended behaviour.
        registry.unregister_source(state.source_id.as_str());
        if let Err(err) = registry.register_source(source).await {
            tracing::warn!(
                error = %CameraError::SourceRejected(err.to_string()),
                "the refreshed stream source could not be registered with the media proxy"
            );
            return;
        }
    }

    match &mut state.snapshot.write().lifecycle {
        CameraLifecycle::Unprobed => (),
        CameraLifecycle::Up { stream_source, .. }
        | CameraLifecycle::Degraded { stream_source, .. } => *stream_source = refreshed,
    }
}

/// Returns `true` when two upstream sources describe the same origin, path, kind and headers.
fn sources_match(left: &BackendStreamSource, right: &BackendStreamSource) -> bool {
    left.upstream_url == right.upstream_url
        && left.kind == right.kind
        && left.upstream_headers == right.upstream_headers
}

/// Counts one failed poll and reports `down` once the threshold is reached.
///
/// The cached stream source is deliberately **not** dropped: a request handler never refreshes
/// it, so dropping it would only turn every stream request into a refusal during an outage.
/// The poll loop refreshes it on the next successful tick instead. The `down` flag is set only
/// after the event was emitted, so a failed emit is retried on the next tick.
fn record_poll_failure(
    state: &CameraState,
    rt: &AdapterRuntime<CameraState>,
    path: &str,
    reason: String,
) {
    let failures = {
        let mut snapshot = state.snapshot.write();
        snapshot.lifecycle.failed();
        if !snapshot.lifecycle.availability_down() {
            return;
        }
        snapshot.lifecycle.failures()
    };
    report_down(
        state,
        rt,
        path,
        sanitize_message(&format!("{reason} ({failures} checks in a row)")),
    );
}

/// Emits one validated `availability@1` Fact on the camera Thing.
fn emit_availability(
    thing: &wrath_adapter_sdk::ThingHandle,
    payload: &Availability,
) -> SdkResult<()> {
    payload
        .validate()
        .map_err(|err| SdkError::handler("invalid_availability", safe_message(&err)))?;
    let value = serde_json::to_value(payload)?;
    thing.emit(availability(), value)?;
    Ok(())
}

/// Returns the adapter-side timeout applied to every backend call.
///
/// It is derived from the poll interval and clamped to
/// [`MIN_BACKEND_TIMEOUT`]..=[`MAX_BACKEND_TIMEOUT`], so a slow interval cannot stall the loop
/// for minutes and a fast one cannot time a backend out after milliseconds.
fn backend_timeout(poll_interval: Duration) -> Duration {
    poll_interval.clamp(MIN_BACKEND_TIMEOUT, MAX_BACKEND_TIMEOUT)
}

/// Runs one backend call under the adapter-side timeout, racing it against shutdown.
///
/// Returns `None` when shutdown was signalled first. A timeout is reported as a handler error
/// carrying `code` and the fixed `timeout_message`, so a hanging backend can never stall
/// startup or the poll loop.
async fn bounded_backend_call<T, F>(
    rt: &AdapterRuntime<CameraState>,
    bound: Duration,
    code: &'static str,
    timeout_message: &'static str,
    future: F,
) -> Option<SdkResult<T>>
where
    F: std::future::Future<Output = CameraResult<T>>,
{
    let mut shutdown = rt.shutdown();
    tokio::select! {
        biased;
        changed = shutdown.changed() => {
            let _ = changed;
            None
        }
        result = tokio::time::timeout(bound, future) => Some(match result {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(err)) => Err(sdk_error(code, &err)),
            Err(_) => Err(SdkError::handler(code, timeout_message)),
        }),
    }
}

/// Validates a camera Thing path against the core grammar and invariant 12.
fn validate_thing_path(raw: &str) -> CameraResult<Path> {
    if raw.is_empty() || raw.len() > MAX_PATH_LEN {
        return Err(CameraError::InvalidConfig(format!(
            "camera path must be 1..={MAX_PATH_LEN} bytes"
        )));
    }
    let parsed = Path::new(raw).map_err(CameraError::Core)?;
    let segments = parsed.segments();
    if segments.len() < 2 {
        return Err(CameraError::InvalidConfig(
            "camera path needs at least two segments, for example /home/cameras/camera_1"
                .to_string(),
        ));
    }
    if segments.len() > MAX_PATH_SEGMENTS {
        return Err(CameraError::InvalidConfig(format!(
            "camera path may have at most {MAX_PATH_SEGMENTS} segments"
        )));
    }
    for segment in &segments {
        if !is_grammar_segment(segment) {
            return Err(CameraError::InvalidConfig(format!(
                "path segment '{segment}' must be lowercase ASCII [a-z0-9_-] starting with a letter or digit"
            )));
        }
    }
    Ok(parsed)
}

/// Returns `true` for a segment allowed by invariant 12's path grammar.
fn is_grammar_segment(segment: &str) -> bool {
    let Some(first) = segment.chars().next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    segment
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
}

/// Returns `true` when `host` is `localhost` or a loopback IP literal.
fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

/// Returns `true` for an opaque secret handle: 1 to [`MAX_SECRET_HANDLE_LEN`] bytes of
/// printable ASCII with no space and no control character.
///
/// The handle is a name for a credential, never the credential, so the rule is deliberately
/// narrow: nothing that could carry a newline into a manifest, a log line or a header.
fn is_valid_secret_handle(handle: &str) -> bool {
    !handle.is_empty()
        && handle.len() <= MAX_SECRET_HANDLE_LEN
        && handle.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// Returns `true` for an adapter name: 1 to [`MAX_ADAPTER_NAME_LEN`] bytes of
/// `[A-Za-z0-9._-]`, not `.` or `..`, so `/adapters/<name>` is one principal segment.
fn is_valid_adapter_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ADAPTER_NAME_LEN
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn adapter_name_error() -> CameraError {
    CameraError::InvalidConfig(format!(
        "adapter_name must be 1 to {MAX_ADAPTER_NAME_LEN} bytes of [A-Za-z0-9._-]"
    ))
}

/// Maps a [`CameraError`] onto a structured handler error with a redacted message.
fn sdk_error(code: &str, err: &CameraError) -> SdkError {
    SdkError::handler(code, safe_message(err))
}

/// Renders an error for the bus or a log line: capped, printable and credential-free.
fn safe_message(err: &CameraError) -> String {
    sanitize_message(&err.to_string())
}

/// Caps a message at [`MAX_ERROR_MESSAGE_LEN`], replaces control characters and redacts
/// anything that looks like a credential.
fn sanitize_message(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_ERROR_MESSAGE_LEN));
    for ch in raw.chars() {
        if cleaned.len() + ch.len_utf8() > MAX_ERROR_MESSAGE_LEN {
            break;
        }
        cleaned.push(if ch.is_control() { ' ' } else { ch });
    }

    let mut redacted = String::with_capacity(cleaned.len());
    for token in cleaned.split_whitespace() {
        if !redacted.is_empty() {
            redacted.push(' ');
        }
        if looks_like_credential(token) {
            redacted.push_str("[redacted]");
        } else {
            redacted.push_str(token);
        }
    }

    redacted.truncate(redacted.floor_char_boundary(MAX_ERROR_MESSAGE_LEN));
    redacted
}

/// Returns `true` for a token that could carry a secret and must never be shown.
fn looks_like_credential(token: &str) -> bool {
    const MARKERS: [&str; 7] = [
        "bearer",
        "authorization",
        "token=",
        "password=",
        "passwd=",
        "secret=",
        "apikey=",
    ];
    let lower = token.to_ascii_lowercase();
    if MARKERS.iter().any(|marker| lower.contains(marker)) {
        return true;
    }
    // URL userinfo: scheme://user:password@host
    token
        .split_once("://")
        .is_some_and(|(_, rest)| rest.contains('@'))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::mock::MockCameraBackend;
    use wrath_adapter_sdk::wrath_core::{Adapter, SandboxCapability, SecretMode};

    #[test]
    fn messages_are_byte_bounded_after_redaction() {
        assert_eq!(
            sanitize_message(&format!("{}🌐", "x".repeat(199))).len(),
            199
        );
        assert!(
            sanitize_message(&format!("bearer {}", "é".repeat(100))).len() <= MAX_ERROR_MESSAGE_LEN
        );
    }

    fn proxy_base() -> Url {
        Url::parse("http://127.0.0.1:8080").expect("the loopback proxy origin parses")
    }

    fn config() -> CameraAdapterConfig {
        CameraAdapterConfig::new("/home/cameras/camera_1", "camera_1", proxy_base())
            .expect("the default configuration validates")
    }

    fn backend() -> Arc<dyn CameraBackend> {
        Arc::new(
            MockCameraBackend::new(
                Url::parse("http://192.0.2.10/mjpeg/stream").expect("the upstream URL parses"),
            )
            .expect("the mock backend validates"),
        )
    }

    #[tokio::test]
    async fn probe_is_visible_during_publication_and_restored_on_failure() {
        let app = CameraAdapter::new(config(), backend()).unwrap().build().unwrap();
        let camera = &app.state().backend;
        let snapshot = &app.state().snapshot;
        snapshot.write().published_down = true;
        for fail in [true, false] {
            let result = publish_probe(
                snapshot,
                camera.probe().await.unwrap(),
                camera.stream_source().await.unwrap(),
                || {
                    let current = snapshot.read();
                    assert!(current.lifecycle.probe().is_some());
                    assert!(current.published_down);
                    if fail {
                        return Err(SdkError::handler("emit_failed", "could not publish"));
                    }
                    Ok(())
                },
            );
            assert_eq!(result.is_err(), fail);
            let current = snapshot.read();
            assert_eq!(current.lifecycle.probe().is_some(), !fail);
            assert_eq!(current.published_down, fail);
        }
    }

    #[tokio::test]
    async fn probe_and_source_survive_exactly_one_outage_together() {
        let mut lifecycle = CameraLifecycle::Unprobed;
        lifecycle.failed();
        assert!(lifecycle.probe().is_none());
        let camera = backend();
        let capabilities = camera.probe().await.unwrap();
        let stream_source = camera.stream_source().await.unwrap();
        lifecycle = CameraLifecycle::Up {
            capabilities,
            stream_source,
        };
        for count in 1..=AVAILABILITY_FAILURE_THRESHOLD + 1 {
            lifecycle.failed();
            assert!(lifecycle.probe().is_some());
            assert_eq!(lifecycle.failures(), count);
            assert_eq!(
                lifecycle.availability_down(),
                count >= AVAILABILITY_FAILURE_THRESHOLD
            );
        }
        lifecycle.recovered();
        assert!(lifecycle.probe().is_some());
        assert_eq!(lifecycle.failures(), 0);
        assert!(!lifecycle.availability_down());
    }

    /// A backend that claims a wider egress than the manifest declares and holds a credential.
    struct WideBackend {
        rule: Option<EgressRule>,
        secret: bool,
    }

    #[async_trait::async_trait]
    impl CameraBackend for WideBackend {
        fn name(&self) -> &'static str {
            "wide"
        }

        fn egress_rule(&self) -> Option<EgressRule> {
            self.rule.clone()
        }

        fn holds_direct_secret(&self) -> bool {
            self.secret
        }

        async fn probe(&self) -> CameraResult<CameraCapabilities> {
            backend().probe().await
        }

        async fn stream_source(&self) -> CameraResult<BackendStreamSource> {
            backend().stream_source().await
        }

        async fn poll_events(&self) -> CameraResult<Vec<crate::backend::CameraEvent>> {
            backend().poll_events().await
        }

        async fn ptz(&self, command: &PtzCommand) -> CameraResult<crate::backend::PtzOutcome> {
            backend().ptz(command).await
        }
    }

    /// Several cameras run side by side: each has its own principal, and the grant that lets
    /// the media proxy carry its video names that camera's adapter and its own path only.
    #[test]
    fn each_named_camera_runs_as_its_own_adapter() {
        assert_eq!(config().adapter_name, ADAPTER_NAME, "an unnamed camera keeps the old name");
        let build = |name: &str, path: &str| {
            let config = CameraAdapterConfig::new(path, name, proxy_base())
                .expect("valid")
                .with_adapter_name(format!("camera-{name}"))
                .expect("a valid name");
            CameraAdapter::new(config, backend())
                .expect("builds")
                .build()
                .expect("app")
        };
        let porch = build("porch", "/cameras/porch");
        let garden = build("garden", "/cameras/garden");
        for (app, name, path) in [(&porch, "porch", "/cameras/porch"), (&garden, "garden", "/cameras/garden")] {
            let manifest = app.manifest();
            let principal = PrincipalId::new(format!("/adapters/camera-{name}")).expect("principal");
            assert_eq!(manifest.principal, principal);
            let media: Vec<_> = manifest
                .bus_grants
                .iter()
                .filter(|grant| grant.schema == SchemaPattern::Exact(media_stream_schema_name()))
                .collect();
            assert_eq!(media.len(), 1);
            assert_eq!(media[0].principal, principal);
            assert_eq!(
                media[0].target,
                GrantTarget::ExactPath(Path::new(path).expect("path"))
            );
        }

        for bad in ["", ".", "..", "camera/porch", "camera porch", &"c".repeat(MAX_ADAPTER_NAME_LEN + 1)] {
            assert!(config().with_adapter_name(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn egress_cidrs_default_to_loopback_and_must_stay_strictly_local() {
        let config = config();
        assert_eq!(config.egress_cidrs, vec!["127.0.0.1/32".to_string()]);

        for bad in [
            "0.0.0.0/0",
            "203.0.113.5/32",
            "10.0.0.0/7",
            "192.168.0.0/16 ",
            "not a cidr",
            "::/0",
        ] {
            let err = config
                .clone()
                .with_egress_cidrs([bad])
                .expect_err("a non-local egress CIDR must be refused");
            assert!(matches!(err, CameraError::InvalidConfig(_)));
            // The refusal must not echo the operator's string: it may be a real address.
            assert!(
                !err.to_string().contains(bad),
                "a refusal must never echo the configured CIDR, got {err}"
            );
        }
        let empty = config
            .clone()
            .with_egress_cidrs(Vec::<String>::new())
            .expect_err("an empty egress list must be refused");
        assert!(matches!(empty, CameraError::InvalidConfig(_)));

        // A LAN camera needs its own strictly local CIDR, and the manifest must say so.
        let lan = config
            .with_egress_cidrs(["192.168.0.0/16", "127.0.0.1/32"])
            .expect("a private LAN range is strictly local");
        assert_eq!(lan.egress_cidrs.len(), 2);

        // A value assigned straight to the public field is checked by validate() too.
        let mut bypassed = lan;
        bypassed.egress_cidrs = vec!["203.0.113.5/32".to_string()];
        assert!(bypassed.validate().is_err());
    }

    #[test]
    fn the_backend_egress_policy_is_derived_from_the_declared_cidrs() {
        let config = config()
            .with_egress_cidrs(["192.168.0.0/16"])
            .expect("a private LAN range is strictly local");
        let policy = config.egress_policy();
        assert_eq!(
            policy.rule,
            EgressRule::LocalOnly {
                cidrs: vec!["192.168.0.0/16".to_string()]
            }
        );
        assert!(!policy.allow_cloud_metadata);
    }

    #[test]
    fn a_backend_that_may_dial_wider_than_the_manifest_is_refused() {
        let manifest = config()
            .with_egress_cidrs(["192.168.0.0/16"])
            .expect("a private LAN range is strictly local");

        // A wider rule is refused, and the message names neither a CIDR nor a host.
        let wider = Arc::new(WideBackend {
            rule: Some(EgressRule::LocalOnly {
                cidrs: vec!["192.168.0.0/16".to_string(), "10.0.0.0/8".to_string()],
            }),
            secret: false,
        });
        let err = CameraAdapter::new(manifest.clone(), wider)
            .expect_err("a backend wider than the manifest must be refused");
        assert!(matches!(err, CameraError::InvalidConfig(_)));
        assert!(!err.to_string().contains("10.0.0.0"));
        assert!(!err.to_string().contains("192.168.0.0"));

        // A subset rule is accepted.
        let subset = Arc::new(WideBackend {
            rule: Some(EgressRule::LocalOnly {
                cidrs: vec!["192.168.0.0/16".to_string()],
            }),
            secret: false,
        });
        CameraAdapter::new(manifest.clone(), subset).expect("a subset backend is accepted");

        // A backend that dials nothing is always fine.
        let none = Arc::new(WideBackend {
            rule: Some(EgressRule::None),
            secret: false,
        });
        CameraAdapter::new(manifest.clone(), none).expect("an EgressRule::None backend is fine");

        // A host-pattern backend cannot be a subset of a LocalOnly manifest.
        let hosts = Arc::new(WideBackend {
            rule: Some(EgressRule::HostPattern {
                hosts: vec!["camera.example".to_string()],
            }),
            secret: false,
        });
        assert!(CameraAdapter::new(manifest, hosts).is_err());
    }

    #[test]
    fn a_backend_holding_a_credential_must_be_paired_with_a_secret_handle() {
        let holder = Arc::new(WideBackend {
            rule: None,
            secret: true,
        });
        let err = CameraAdapter::new(config(), holder.clone())
            .expect_err("a backend holding raw secret material must be refused");
        assert!(matches!(err, CameraError::InvalidConfig(_)));
        assert!(!err.to_string().contains("secret://"));

        let declared = config()
            .with_camera_secret_handle("secret://camera_1_basic")
            .expect("an opaque handle is accepted");
        CameraAdapter::new(declared, holder).expect("a declared secret handle pairs the backend");
    }

    #[test]
    fn a_secret_handle_must_be_a_short_opaque_token() {
        for bad in [
            "",
            "handle with spaces",
            "handle\n",
            "handle\u{7}",
            "handle\u{0}",
        ] {
            let err = config()
                .with_camera_secret_handle(bad)
                .expect_err("an unsafe secret handle must be refused");
            assert!(matches!(err, CameraError::InvalidConfig(_)));
        }
        let long = "a".repeat(MAX_SECRET_HANDLE_LEN + 1);
        assert!(config().with_camera_secret_handle(long).is_err());

        let good = config()
            .with_camera_secret_handle("secret://camera_1_basic")
            .expect("an opaque handle is accepted");
        assert_eq!(
            good.camera_secret_handle.as_deref(),
            Some("secret://camera_1_basic")
        );
        // The handle is a name, never the credential, so it is safe to render.
        assert!(format!("{good:?}").contains("secret://camera_1_basic"));
    }

    #[test]
    fn the_manifest_declares_the_configured_egress_and_secret() {
        let config = config()
            .with_egress_cidrs(["192.168.0.0/16"])
            .expect("a private LAN range is strictly local")
            .with_camera_secret_handle("secret://camera_1_basic")
            .expect("an opaque handle is accepted");
        let app = CameraAdapter::new(config, backend())
            .expect("the adapter builds")
            .build()
            .expect("the AdapterApp builds");
        let manifest = app.manifest();
        manifest
            .validate()
            .expect("the manifest passes core validation, including the Exfiltration Triangle");
        assert!(manifest.sandbox.contains(&SandboxCapability::Egress(
            EgressRule::LocalOnly {
                cidrs: vec!["192.168.0.0/16".to_string()]
            }
        )));
        assert!(manifest.sandbox.contains(&SandboxCapability::Secret(
            SecretMode::DirectLocalOnly {
                handle: "secret://camera_1_basic".to_string()
            }
        )));
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|schema| *schema == availability()));
    }

    #[test]
    fn the_manifest_declares_no_secret_when_none_is_configured() {
        let app = CameraAdapter::new(config(), backend())
            .expect("the adapter builds")
            .build()
            .expect("the AdapterApp builds");
        let manifest = app.manifest();
        assert!(manifest
            .sandbox
            .iter()
            .all(|capability| !matches!(capability, SandboxCapability::Secret(_))));
        assert!(manifest.sandbox.contains(&SandboxCapability::Egress(
            EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()]
            }
        )));
    }

    #[test]
    fn the_owned_prefix_is_the_camera_path_itself() {
        let owned = config().owned_prefix().expect("the owned prefix resolves");
        assert_eq!(owned, "/home/cameras/camera_1");
        let glob = PathGlob::new(owned.as_str()).expect("the owned prefix is a valid glob");
        assert!(glob.matches(&Path::new("/home/cameras/camera_1").expect("path valid")));
        assert!(
            !glob.matches(&Path::new("/home/cameras/camera_2").expect("path valid")),
            "a sibling camera must not be inside this adapter's owned tree"
        );
        assert!(
            !glob.matches(&Path::new("/home/cameras").expect("path valid")),
            "the parent must not be inside this adapter's owned tree"
        );
    }

    #[test]
    fn the_manifest_asks_for_nothing_wider_than_the_camera_path() {
        let app = CameraAdapter::new(config(), backend())
            .expect("the adapter builds")
            .build()
            .expect("the AdapterApp builds");
        let manifest = app.manifest();
        let camera_path = Path::new("/home/cameras/camera_1").expect("the camera path is valid");
        let sibling = Path::new("/home/cameras/camera_2").expect("the sibling path is valid");
        let bus_path = Path::new("/system/bus").expect("the bus path is valid");

        for grant in &manifest.bus_grants {
            if grant.action == BusAction::RegisterSchema {
                // Schema registration is the one grant that is not about the camera Thing.
                assert!(matches!(&grant.target, GrantTarget::ExactPath(path) if *path == bus_path));
                continue;
            }
            match &grant.target {
                GrantTarget::ExactPath(path) => assert_eq!(
                    path, &camera_path,
                    "an exact-path grant must name the camera Thing and nothing else"
                ),
                GrantTarget::PathGlob(glob) => {
                    assert!(
                        glob.matches(&camera_path),
                        "a glob grant must cover the camera Thing, got {glob}"
                    );
                    assert!(
                        !glob.matches(&sibling),
                        "no grant may cover a sibling Thing under the same parent, got {glob}"
                    );
                }
                GrantTarget::Thing(_) => {}
            }
        }

        // The adapter never emits the two request schemas, so it asks for no Emit grant for them.
        for grant in &manifest.bus_grants {
            if grant.action == BusAction::Emit {
                assert!(
                    !grant.schema.matches(&camera_stream_request())
                        && !grant.schema.matches(&ptz_request()),
                    "an Emit grant for a request schema this adapter never emits is unnecessary, got {:?}",
                    grant.schema
                );
            }
        }

        // The one extra Receive grant the media proxy needs is pinned to the exact camera path.
        assert!(
            manifest.bus_grants.iter().any(|grant| {
                grant.action == BusAction::Receive
                    && matches!(&grant.schema, SchemaPattern::Exact(name) if *name == media_stream_schema_name())
                    && matches!(&grant.target, GrantTarget::ExactPath(path) if *path == camera_path)
            }),
            "the media.stream@1 Receive grant must be pinned to the exact camera path"
        );
    }

    #[test]
    fn the_backend_timeout_is_derived_from_the_poll_interval_and_bounded() {
        assert_eq!(
            backend_timeout(MIN_POLL_INTERVAL),
            MIN_BACKEND_TIMEOUT,
            "a fast poll interval must still give a backend at least one second"
        );
        assert_eq!(
            backend_timeout(MAX_POLL_INTERVAL),
            MAX_BACKEND_TIMEOUT,
            "a slow poll interval must never time a backend out after more than 30 seconds"
        );
        assert_eq!(
            backend_timeout(Duration::from_secs(5)),
            Duration::from_secs(5)
        );
    }

    #[test]
    fn the_startup_bound_is_configurable_validated_and_independent_of_the_poll_interval() {
        assert_eq!(config().startup_timeout, DEFAULT_STARTUP_TIMEOUT);
        assert!(
            DEFAULT_STARTUP_TIMEOUT >= Duration::from_secs(30),
            "a startup probe may be several sequential round trips, so the default must be generous"
        );

        // A short poll interval does not shrink the startup bound.
        let fast = config()
            .with_poll_interval(MIN_POLL_INTERVAL)
            .expect("the poll interval clamps")
            .with_startup_timeout(Duration::from_secs(60))
            .expect("a 60 second startup bound is accepted");
        assert_eq!(fast.startup_timeout, Duration::from_secs(60));

        assert!(config()
            .with_startup_timeout(MIN_STARTUP_TIMEOUT - Duration::from_millis(1))
            .is_err());
        assert!(config()
            .with_startup_timeout(MAX_STARTUP_TIMEOUT + Duration::from_secs(1))
            .is_err());

        // A value assigned straight to the public field is checked by validate() too.
        let mut bypassed = config();
        bypassed.startup_timeout = Duration::from_secs(0);
        assert!(bypassed.validate().is_err());
    }

    #[test]
    fn offer_caps_are_validated_and_carried_into_the_broker() {
        assert!(config().with_max_offers_per_principal(0).is_err());
        assert!(config().with_offer_ttl(MIN_OFFER_TTL_SECS - 1).is_err());
        assert!(config().with_offer_ttl(MAX_OFFER_TTL_SECS + 1).is_err());
        assert!(config().with_offer_ttl(MIN_OFFER_TTL_SECS).is_ok());

        // The adapter accepts exactly what the broker accepts: a per-principal cap above half
        // the table is refused by the adapter too, not only by the broker.
        let lock_out = config()
            .with_max_offers(4)
            .expect("four offers is inside its own range")
            .with_max_offers_per_principal(3)
            .expect("three per principal is inside its own range");
        assert!(lock_out.validate().is_err());
        assert!(CameraAdapter::new(lock_out, backend()).is_err());

        let adapter = CameraAdapter::new(
            config()
                .with_max_offers(4)
                .expect("four offers is valid")
                .with_max_offers_per_principal(2)
                .expect("a per-principal cap of two is valid"),
            backend(),
        )
        .expect("the adapter builds");
        let rendered = format!("{:?}", adapter.broker());
        assert!(rendered.contains("per_principal_capacity"));
    }
}
