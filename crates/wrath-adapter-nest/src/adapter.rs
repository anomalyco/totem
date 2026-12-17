//! Host-side shell for the pure Nest SDM codec.
//!
//! Everything in this module is host policy and I/O; every decision about *what* to send and
//! *what a reply means* lives in [`crate::codec`], [`crate::sdm`] and [`crate::pubsub`]. This file:
//!
//! - validates the configured origin, project and subscription, and derives the host allowlist;
//! - performs every HTTPS exchange through the host-owned [`EgressBroker`], which expands the
//!   configured opaque `secret://` handle with a sealed OAuth 2.0 access token, refreshing it
//!   through `HttpOAuthRefresher` when it is expiring;
//! - folds each reply into the codec, then performs the effects the codec returns: mounts,
//!   Facts, Pub/Sub acknowledgements, commands and diagnostics;
//! - polls the device list on a bounded interval and the Pub/Sub subscription on its own
//!   interval, with exponential backoff, and never fails readiness because Google happened to be
//!   unreachable at start-up.
//!
//! # Credentials
//!
//! A configuration names a handle, never a token. The handle is put into an
//! `Authorization: Bearer <handle>` header and the broker replaces the placeholder with the
//! sealed access token after checking the manifest's egress rule, the secret's own host
//! allowlist and its expiry. Neither this module nor the codec ever sees the token, the refresh
//! token or a client secret, and the broker redacts the token from any response or error it
//! returns.
//!
//! # Two origins, one allowlist
//!
//! The SDM REST origin and the Pub/Sub origin are separate host patterns in one manifest egress
//! rule. A deployment that uses only the REST list can leave `pubsub_subscription` unset; the
//! Pub/Sub origin is then unused, but it remains in the allowlist so enabling events later is a
//! configuration change rather than a manifest change.
//!
//! # An older answer never overwrites a newer one
//!
//! The device poll, the Pub/Sub pull and request handlers run side by side, so what they learn
//! can arrive out of order:
//!
//! - A device-list poll sent before a command can be answered after the command was confirmed.
//!   Polls and commands are stamped per thermostat in the SDK's [`StateFence`]. The state owner
//!   skips stale slots before changing any facts. An applied Pub/Sub event counts as a write
//!   too, so a poll that left before it does not overwrite it.
//! - Of two commands to one thermostat the older one can be answered last; its answer is not
//!   applied.
//! - Pub/Sub events are ordered per field by Google timestamps. When SDM returns a Date
//!   header, its time also fences older events after a command. Without that header we
//!   cannot date the confirmation. The host clock never participates in this comparison.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use wrath_adapter_sdk::schemas::CameraEventHistory;

use tokio::sync::{mpsc, oneshot, watch};
use url::Url;
use wrath_adapter_sdk::names::{name_schema, NAME_SCHEMA};
use wrath_adapter_sdk::pure::{SchemaTag, ThingKey};
use wrath_adapter_sdk::wrath_core::{EgressRule, SafetyClass, Schema, SchemaName, SchemaPattern};
use wrath_adapter_sdk::{
    schemas, AdapterApp, AdapterRuntime, FenceStamp, HandlerResponse, RequestContext, SdkError,
    SdkResult, StateFence,
};
use wrath_adapter_vault::{is_valid_secret_name, EgressBroker, EgressRequest, EgressResponse};

use crate::codec::{
    self, is_critical_schema_tag, NestCodec, NestEffect, NestInput, NestState, RequestPurpose,
    RequestTarget, WireRequest, CRITICAL_SCHEMA_TAGS, DETECTION_SCHEMA_TAG,
    DOORBELL_RING_SCHEMA_TAG, HUMIDITY_SCHEMA_TAG, MOTION_SCHEMA_TAG, SOUND_SCHEMA_TAG,
    TEMPERATURE_SCHEMA_TAG, THERMOSTAT_SCHEMA_TAG,
};
use crate::discovery::ADAPTER_ID;

/// Default SDM REST origin, including the version prefix.
pub const DEFAULT_API_BASE_URL: &str = "https://smartdevicemanagement.googleapis.com/v1";

/// Default Cloud Pub/Sub REST origin, including the version prefix.
pub const DEFAULT_PUBSUB_BASE_URL: &str = "https://pubsub.googleapis.com/v1";

/// Default interval between full device-list polls.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(300);

/// Smallest device-list poll interval this adapter will run.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Largest device-list poll interval this adapter will run.
pub const MAX_POLL_INTERVAL: Duration = Duration::from_secs(3_600);

/// Default interval between Pub/Sub pulls.
pub const DEFAULT_PUBSUB_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Smallest Pub/Sub poll interval this adapter will run.
pub const MIN_PUBSUB_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Largest Pub/Sub poll interval this adapter will run.
pub const MAX_PUBSUB_POLL_INTERVAL: Duration = Duration::from_secs(300);

/// Default per-request timeout handed to the egress broker.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Largest per-request timeout accepted.
pub const MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

const SECRET_SCHEME: &str = "secret://";
const MAX_HOST_PATTERN_LEN: usize = 253;

/// The usual Google Nest deployment, expressed as one value.
///
/// Every field is public because other host code can read it, so [`NestConfig::validate`] runs
/// again inside both builders. Mutating a field after construction therefore cannot smuggle a
/// public plain-HTTP origin, an unsafe subscription or a raw token past validation.
#[derive(Debug, Clone)]
pub struct NestConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Google Cloud project that owns the SDM enterprise.
    pub project_id: String,
    /// SDM REST origin, including the `/v1` prefix.
    pub api_base_url: String,
    /// Pub/Sub REST origin, including the `/v1` prefix.
    pub pubsub_base_url: String,
    /// Opaque vault handle of the sealed OAuth 2.0 credential.
    pub secret_handle: String,
    /// Full Pub/Sub subscription name (`projects/{project}/subscriptions/{id}`), when events are used.
    pub pubsub_subscription: Option<String>,
    /// Host patterns; empty means "derive from the two origins".
    pub egress_hosts: Vec<String>,
    /// Interval between full device-list polls.
    pub poll_interval: Duration,
    /// Interval between Pub/Sub pulls.
    pub pubsub_poll_interval: Duration,
    /// Per-request timeout handed to the egress broker.
    pub request_timeout: Duration,
    /// Messages requested per pull.
    pub max_messages: usize,
    /// Whether `detection@1` and `doorbell.ring@1` are kept in history: the hub's one rule,
    /// the same for every integration that reports them. Live only by default.
    pub event_history: CameraEventHistory,
}

impl NestConfig {
    /// A configuration for one SDM project, with Google's production origins.
    ///
    /// The secret handle is empty until [`NestConfig::with_secret_handle`] is called, and
    /// [`NestConfig::validate`] refuses a configuration without one.
    #[must_use]
    pub fn new(project_id: impl Into<String>) -> Self {
        Self {
            name: "nest".to_string(),
            owned_prefix: "/nest".to_string(),
            project_id: project_id.into(),
            api_base_url: DEFAULT_API_BASE_URL.to_string(),
            pubsub_base_url: DEFAULT_PUBSUB_BASE_URL.to_string(),
            secret_handle: String::new(),
            pubsub_subscription: None,
            egress_hosts: Vec::new(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            pubsub_poll_interval: DEFAULT_PUBSUB_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_messages: codec::DEFAULT_MAX_MESSAGES,
            event_history: CameraEventHistory::default(),
        }
    }

    /// Sets the adapter name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the prefix the adapter owns on the bus.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Sets the opaque vault handle holding the sealed OAuth 2.0 credential.
    #[must_use]
    pub fn with_secret_handle(mut self, handle: impl Into<String>) -> Self {
        self.secret_handle = handle.into();
        self
    }

    /// Enables Pub/Sub event delivery for a subscription.
    #[must_use]
    pub fn with_pubsub_subscription(mut self, subscription: impl Into<String>) -> Self {
        self.pubsub_subscription = Some(subscription.into());
        self
    }

    /// Overrides the SDM REST origin. Intended for tests and regional proxies.
    #[must_use]
    pub fn with_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.api_base_url = url.into();
        self
    }

    /// Overrides the Pub/Sub REST origin. Intended for tests and regional proxies.
    #[must_use]
    pub fn with_pubsub_base_url(mut self, url: impl Into<String>) -> Self {
        self.pubsub_base_url = url.into();
        self
    }

    /// Replaces the derived egress host allowlist.
    #[must_use]
    pub fn with_egress_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.egress_hosts = hosts.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the device-list poll interval, clamped to this adapter's bounds.
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.clamp(MIN_POLL_INTERVAL, MAX_POLL_INTERVAL);
        self
    }

    /// Sets the Pub/Sub poll interval, clamped to this adapter's bounds.
    #[must_use]
    pub fn with_pubsub_poll_interval(mut self, interval: Duration) -> Self {
        self.pubsub_poll_interval =
            interval.clamp(MIN_PUBSUB_POLL_INTERVAL, MAX_PUBSUB_POLL_INTERVAL);
        self
    }

    /// Sets the per-request timeout, clamped to this adapter's bounds.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.clamp(Duration::from_millis(100), MAX_REQUEST_TIMEOUT);
        self
    }

    /// Sets how many messages one pull asks for.
    #[must_use]
    pub fn with_max_messages(mut self, max_messages: usize) -> Self {
        self.max_messages = max_messages.clamp(1, codec::MAX_MESSAGES);
        self
    }

    /// Follows the hub's rule for whether detections and doorbell rings are kept in history.
    #[must_use]
    pub fn with_event_history(mut self, history: CameraEventHistory) -> Self {
        self.event_history = history;
        self
    }

    /// Returns the codec this configuration describes.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the project id is not a safe segment.
    pub fn codec(&self) -> SdkResult<NestCodec> {
        NestCodec::new(self.project_id.clone())
            .map_err(|err| SdkError::handler(err.code(), err.to_string()))
    }

    /// Validates the name, prefix, project, origins, secret handle, subscription and intervals.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] naming the first invalid field.
    pub fn validate(&self) -> SdkResult<()> {
        if !valid_segment(&self.name) {
            return Err(config_error(
                "invalid_name",
                "adapter name must be a single path segment",
            ));
        }
        if !valid_prefix(&self.owned_prefix) {
            return Err(config_error(
                "invalid_prefix",
                "owned_prefix must begin with '/' and must not end with '/'",
            ));
        }
        let codec = self.codec()?;
        validate_base_url(&self.api_base_url, "api_base_url")?;
        validate_base_url(&self.pubsub_base_url, "pubsub_base_url")?;
        if !self.secret_handle.starts_with(SECRET_SCHEME) {
            return Err(config_error(
                "invalid_secret_handle",
                "secret_handle must be an opaque secret:// reference",
            ));
        }
        let name = self
            .secret_handle
            .strip_prefix(SECRET_SCHEME)
            .unwrap_or_default();
        if !is_valid_secret_name(name) {
            return Err(config_error(
                "invalid_secret_handle",
                "secret_handle must name a vault secret, not carry a token",
            ));
        }
        if let Some(subscription) = self.pubsub_subscription.as_deref() {
            codec
                .pubsub_pull_request(subscription, self.max_messages)
                .map_err(|err| config_error(err.code(), &err.to_string()))?;
        }
        if !(1..=codec::MAX_MESSAGES).contains(&self.max_messages) {
            return Err(config_error(
                "invalid_max_messages",
                "max_messages must be between 1 and 100",
            ));
        }
        if self.poll_interval < MIN_POLL_INTERVAL || self.poll_interval > MAX_POLL_INTERVAL {
            return Err(config_error(
                "invalid_poll_interval",
                "poll_interval is outside this adapter's bounds",
            ));
        }
        if self.pubsub_poll_interval < MIN_PUBSUB_POLL_INTERVAL
            || self.pubsub_poll_interval > MAX_PUBSUB_POLL_INTERVAL
        {
            return Err(config_error(
                "invalid_pubsub_poll_interval",
                "pubsub_poll_interval is outside this adapter's bounds",
            ));
        }
        if self.request_timeout.is_zero() || self.request_timeout > MAX_REQUEST_TIMEOUT {
            return Err(config_error(
                "invalid_request_timeout",
                "request_timeout is outside this adapter's bounds",
            ));
        }
        for host in &self.egress_hosts {
            if !valid_host_pattern(host) {
                return Err(config_error(
                    "invalid_egress_host",
                    "egress_hosts entries must be host patterns",
                ));
            }
        }
        Ok(())
    }

    /// The host patterns implied by the two origins, deduplicated and sorted.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when an origin has no usable host.
    pub fn derived_egress_hosts(&self) -> SdkResult<Vec<String>> {
        let mut hosts = Vec::new();
        for raw in [&self.api_base_url, &self.pubsub_base_url] {
            let url = Url::parse(raw).map_err(|err| {
                SdkError::handler("invalid_base_url", format!("base URL is invalid: {err}"))
            })?;
            let host = url
                .host_str()
                .ok_or_else(|| config_error("invalid_base_url", "base URL has no host"))?
                .trim_matches(['[', ']'])
                .to_ascii_lowercase();
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        hosts.sort();
        Ok(hosts)
    }

    /// Whether Pub/Sub event delivery is configured.
    #[must_use]
    pub fn has_pubsub(&self) -> bool {
        self.pubsub_subscription.is_some()
    }
}

/// Name accessors of the projected schemas, re-exported so a caller does not need a second
/// dependency to name one.
pub use wrath_adapter_camera::schemas::{detection, doorbell_ring, motion};
pub use wrath_adapter_sdk::schemas::{humidity, temperature, thermostat};

/// The `sound@1` schema name.
#[must_use]
pub fn sound() -> SchemaName {
    SchemaName::parse(SOUND_SCHEMA_TAG).expect("static sound@1 schema is valid")
}

/// The `thermostat@1` descriptor.
#[must_use]
pub fn thermostat_schema() -> Schema {
    schemas::thermostat_schema()
}

/// The `temperature@1` descriptor.
#[must_use]
pub fn temperature_schema() -> Schema {
    schemas::temperature_schema()
}

/// The `humidity@1` descriptor.
#[must_use]
pub fn humidity_schema() -> Schema {
    schemas::humidity_schema()
}

/// The `motion@1` descriptor owned by `wrath-adapter-camera`.
#[must_use]
pub fn motion_schema() -> Schema {
    wrath_adapter_camera::schemas::motion_schema()
}

/// The shared `detection@1` descriptor under the hub's default rule (live only).
#[must_use]
pub fn detection_schema() -> Schema {
    wrath_adapter_camera::schemas::detection_schema()
}

/// The shared `doorbell.ring@1` descriptor under the hub's default rule (live only).
#[must_use]
pub fn doorbell_ring_schema() -> Schema {
    wrath_adapter_camera::schemas::doorbell_ring_schema()
}

/// The `sound@1` descriptor owned by this crate.
///
/// Non-retained and `SafetyClass::Standard`, because a sound is a fact about a moment.
#[must_use]
pub fn sound_schema() -> Schema {
    Schema::new(
        SchemaName::parse(SOUND_SCHEMA_TAG).expect("static sound@1 schema is valid"),
        serde_json::json!({
            "type": "object",
            "required": ["detected", "observed_at"],
            "properties": {
                "detected": { "type": "boolean" },
                "observed_at": { "type": "string", "format": "date-time" }
            },
            "additionalProperties": false
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Sound detection reported by a camera or doorbell")
}

/// Every schema this adapter emits, under the hub's default rule for camera events.
#[must_use]
pub fn nest_schemas() -> Vec<Schema> {
    nest_schemas_with_history(CameraEventHistory::default())
}

/// Every schema this adapter emits, with `detection@1` and `doorbell.ring@1` kept in history
/// or not as the hub's one rule says, so Nest registers the same definition as every other
/// camera integration.
#[must_use]
pub fn nest_schemas_with_history(history: CameraEventHistory) -> Vec<Schema> {
    use wrath_adapter_sdk::schemas as shared;
    vec![
        name_schema(),
        thermostat_schema(),
        temperature_schema(),
        humidity_schema(),
        motion_schema(),
        shared::detection_schema(history),
        shared::doorbell_ring_schema(history),
        sound_schema(),
    ]
}

/// Refuses a schema set that downgrades a barrier schema or misclassifies one of ours.
///
/// # Errors
///
/// [`SdkError::Handler`] when a registered descriptor is critical or a projected schema is not
/// `SafetyClass::Standard`.
pub fn validate_schemas(registered: &[Schema]) -> SdkResult<()> {
    for &tag in EMITTED_TAGS {
        if is_critical_schema_tag(tag) {
            return Err(config_error(
                "critical_schema",
                "this adapter must not publish a critical schema",
            ));
        }
        let name = schema_name(tag)?;
        match registered.iter().find(|schema| schema.name == name) {
            Some(schema) if schema.safety == SafetyClass::Standard => {}
            Some(_) => {
                return Err(config_error(
                    "schema_safety",
                    "every projected schema must stay SafetyClass::Standard",
                ));
            }
            None => {
                return Err(config_error(
                    "schema_missing",
                    "a projected schema descriptor is missing",
                ));
            }
        }
    }
    for tag in CRITICAL_SCHEMA_TAGS {
        if !is_critical_schema_tag(tag) {
            return Err(config_error(
                "critical_schema",
                "the critical schema guard is inconsistent",
            ));
        }
    }
    Ok(())
}

const EMITTED_TAGS: &[&str] = &[
    NAME_SCHEMA,
    THERMOSTAT_SCHEMA_TAG,
    TEMPERATURE_SCHEMA_TAG,
    HUMIDITY_SCHEMA_TAG,
    MOTION_SCHEMA_TAG,
    DETECTION_SCHEMA_TAG,
    DOORBELL_RING_SCHEMA_TAG,
    SOUND_SCHEMA_TAG,
];

struct Shared {
    codec: NestCodec,
    config: NestConfig,
    broker: Arc<EgressBroker>,
    published: watch::Sender<Arc<Published>>,
}

// Only the runner changes the fence and applies replies. Network requests run
// concurrently and send their results back to the owner in completion order.
#[derive(Clone)]
struct Snapshot {
    state: Arc<NestState>,
    stamp: FenceStamp,
}

struct Published {
    snapshot: Snapshot,
    phase: SharedPhase,
}

enum SharedPhase {
    Uninitialized,
    Starting {
        inbox_rx: mpsc::Receiver<Update>,
        update_tx: mpsc::Sender<Update>,
    },
    Running {
        update_tx: mpsc::Sender<Update>,
    },
    Stopped,
}

// The inbox and its publication have the same lifetime, including cancellation.
// A previous runner dropping after restart must not stop its successor.
struct Runner<'a> {
    shared: &'a Shared,
    rx: mpsc::Receiver<Update>,
    tx: mpsc::Sender<Update>,
}

impl SharedPhase {
    fn owned_by(&self, owner: &mpsc::Sender<Update>) -> bool {
        matches!(self, Self::Running { update_tx } if update_tx.same_channel(owner))
    }
}

impl Drop for Runner<'_> {
    fn drop(&mut self) {
        self.shared.published.send_if_modified(|published| {
            if published.phase.owned_by(&self.tx) {
                *published = Arc::new(Published {
                    snapshot: published.snapshot.clone(),
                    phase: SharedPhase::Stopped,
                });
                return true;
            }
            false
        });
    }
}

enum Update {
    Devices {
        body: Vec<u8>,
        stamp: FenceStamp,
    },
    Events {
        body: Vec<u8>,
        ack: oneshot::Sender<Vec<String>>,
    },
    Start {
        key: ThingKey,
        reply: oneshot::Sender<FenceStamp>,
    },
    Command {
        req: Box<RequestContext>,
        plan: Box<codec::CommandPlan>,
        stamp: FenceStamp,
        result: SdkResult<EgressResponse>,
        more: bool,
        reply: oneshot::Sender<SdkResult<Option<FenceStamp>>>,
    },
}

fn stopped() -> SdkError {
    SdkError::handler("unavailable", "the device state owner is not running")
}

impl Shared {
    fn new(codec: NestCodec, config: NestConfig, broker: Arc<EgressBroker>) -> Self {
        Self {
            codec,
            config,
            broker,
            published: watch::channel(Arc::new(Published {
                snapshot: Snapshot {
                    state: Arc::default(),
                    stamp: StateFence::new().read_started(),
                },
                phase: SharedPhase::Uninitialized,
            }))
            .0,
        }
    }

    fn initialize(&self, state: NestState) {
        let (update_tx, inbox_rx) = mpsc::channel(64);
        self.published.send_replace(Arc::new(Published {
            snapshot: Snapshot {
                state: Arc::new(state),
                stamp: StateFence::new().read_started(),
            },
            phase: SharedPhase::Starting {
                inbox_rx,
                update_tx,
            },
        }));
    }

    fn snapshot(&self) -> Snapshot {
        self.published.borrow().snapshot.clone()
    }

    fn start(&self) -> SdkResult<(Runner<'_>, Snapshot)> {
        let mut started = None;
        self.published.send_if_modified(|published| {
            // Readers only clone Snapshot, so the startup inbox always has a single owner.
            let Some(published) = Arc::get_mut(published) else {
                return false;
            };
            let previous = std::mem::replace(&mut published.phase, SharedPhase::Stopped);
            let SharedPhase::Starting {
                inbox_rx,
                update_tx,
            } = previous
            else {
                published.phase = previous;
                return false;
            };
            published.phase = SharedPhase::Running {
                update_tx: update_tx.clone(),
            };
            started = Some((
                Runner {
                    shared: self,
                    rx: inbox_rx,
                    tx: update_tx,
                },
                published.snapshot.clone(),
            ));
            true
        });
        started.ok_or_else(stopped)
    }

    async fn submit(&self, update: Update) -> SdkResult<()> {
        let tx = match &self.published.borrow().phase {
            SharedPhase::Starting { update_tx, .. } | SharedPhase::Running { update_tx } => {
                update_tx.clone()
            }
            SharedPhase::Uninitialized | SharedPhase::Stopped => return Err(stopped()),
        };
        tx.send(update).await.map_err(|_| stopped())
    }

    fn apply_update(
        &self,
        rt: &AdapterRuntime,
        next: &mut Snapshot,
        fence: &mut StateFence,
        update: Update,
        owner: &mpsc::Sender<Update>,
    ) {
        let publish = |next: &mut Snapshot, fence: &StateFence| {
            next.stamp = fence.read_started();
            self.published.send_if_modified(|published| {
                if published.phase.owned_by(owner) {
                    *published = Arc::new(Published {
                        snapshot: next.clone(),
                        phase: SharedPhase::Running {
                            update_tx: owner.clone(),
                        },
                    });
                    return true;
                }
                false
            });
        };
        match update {
            Update::Devices { body, stamp } => {
                self.apply_listing(rt, Arc::make_mut(&mut next.state), &body, |key| {
                    fence.is_current(key, stamp)
                });
                publish(next, fence);
            }
            Update::Events { body, ack } => {
                let (state, effects) = self
                    .codec
                    .reduce(&next.state, NestInput::PubSubPull { body });
                next.state = Arc::new(state);
                for effect in &effects {
                    if let NestEffect::EmitFact { key, .. } = effect {
                        let stamp = fence.command_started(key.as_str());
                        fence.command_settled(key.as_str(), stamp);
                    }
                }
                let ids = self.apply_effects(rt, Arc::make_mut(&mut next.state), effects);
                publish(next, fence);
                let _ = ack.send(ids);
            }
            Update::Start { key, reply } => {
                let stamp = fence.command_started(key.as_str());
                publish(next, fence);
                let _ = reply.send(stamp);
            }
            Update::Command {
                req,
                plan,
                stamp,
                result,
                more,
                reply,
            } => {
                let key = plan.key.clone();
                let current = fence.command_settled(key.as_str(), stamp);
                let outcome = result.and_then(|response| {
                    if !current {
                        return Ok(None);
                    }
                    let google_time = google_date_ms(&response);
                    let (mut state, effects) = self.codec.reduce(
                        &next.state,
                        NestInput::CommandReply {
                            plan: *plan,
                            body: response.body,
                        },
                    );
                    if let Some(sent_at_ms) = google_time {
                        let settled = NestInput::CommandSettled {
                            key: key.clone(),
                            sent_at_ms,
                        };
                        state = self.codec.reduce(&state, settled).0;
                    }
                    next.state = Arc::new(state);
                    self.apply_command_effects(&req, effects)?;
                    Ok(more.then(|| fence.command_started(key.as_str())))
                });
                publish(next, fence);
                let _ = reply.send(outcome);
            }
        }
    }

    fn apply_command_effects(
        &self,
        req: &RequestContext,
        effects: Vec<NestEffect>,
    ) -> SdkResult<()> {
        for effect in effects {
            match effect {
                NestEffect::EmitFact {
                    key,
                    schema,
                    payload,
                } => {
                    let path = self.bus_path(&key);
                    let handle = req.runtime.thing(&path).ok_or_else(|| {
                        SdkError::handler("unknown_thing", format!("no Nest device at {path}"))
                    })?;
                    handle.emit_caused_by(&req.event, schema_name(schema.as_str())?, payload)?;
                }
                NestEffect::Diagnostic { code, message } => {
                    tracing::warn!(%code, %message, "could not apply a Nest command reply");
                }
                NestEffect::Rejected { code, message } => {
                    return Err(SdkError::handler(code, message));
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn command_response(&self, key: &ThingKey) -> SdkResult<HandlerResponse> {
        let payload = self
            .codec
            .command_response(&self.snapshot().state, key)
            .ok_or_else(|| {
                SdkError::handler(
                    "unknown_thing",
                    "no current thermostat state for this request",
                )
            })?;
        Ok(HandlerResponse::with_schema(
            schema_name(THERMOSTAT_SCHEMA_TAG)?,
            payload,
        ))
    }

    fn bus_path(&self, key: &ThingKey) -> String {
        format!("{}/{}", self.config.owned_prefix, key.as_str())
    }

    /// Performs one HTTPS request through the host-owned egress broker.
    async fn request(
        &self,
        rt: &AdapterRuntime,
        request: &WireRequest,
    ) -> SdkResult<EgressResponse> {
        let base = match request.target {
            RequestTarget::Sdm => &self.config.api_base_url,
            RequestTarget::PubSub => &self.config.pubsub_base_url,
        };
        let url = format!("{}{}", base.trim_end_matches('/'), request.path);
        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Authorization".to_string(),
                format!(
                    "Bearer {}{}",
                    SECRET_SCHEME,
                    secret_name(&self.config.secret_handle)
                ),
            ),
        ];
        let egress = EgressRequest {
            method: request.method.as_str().to_string(),
            url,
            headers,
            body: request.body.clone(),
            timeout_ms: Some(duration_millis(self.config.request_timeout)),
        };
        let response = self
            .broker
            .execute(rt.ctx().manifest(), egress)
            .await
            .map_err(|err| SdkError::HttpTransport(err.to_string()))?;
        if !(200..300).contains(&response.status) || response.status == 206 {
            let detail =
                String::from_utf8_lossy(&response.body[..response.body.len().min(256)]).to_string();
            return Err(SdkError::HttpStatus {
                status: response.status,
                detail,
            });
        }
        Ok(response)
    }

    /// Performs every non-command effect and returns the Pub/Sub ids to acknowledge.
    fn apply_effects(
        &self,
        rt: &AdapterRuntime,
        state: &mut NestState,
        effects: Vec<NestEffect>,
    ) -> Vec<String> {
        let mut ack_ids = Vec::new();
        for effect in effects {
            match effect {
                NestEffect::MountThing {
                    key,
                    emitted,
                    accepted,
                } => {
                    let path = self.bus_path(&key);
                    if rt.thing(&path).is_some() {
                        continue;
                    }
                    if let Err(err) = rt.mount_thing(&path, names(&emitted), names(&accepted)) {
                        state.mount_failed(&key);
                        tracing::warn!(path = %path, error = %err, "Could not add a Google Nest device to the hub");
                    }
                }
                NestEffect::EmitFact {
                    key,
                    schema,
                    payload,
                } => {
                    let path = self.bus_path(&key);
                    match rt.thing(&path) {
                        Some(handle) => {
                            if let Ok(name) = schema_name(schema.as_str()) {
                                if let Err(err) = handle.emit(name, payload) {
                                    tracing::warn!(path = %path, error = %err, "Could not publish a Google Nest reading");
                                }
                            }
                        }
                        None => {
                            tracing::debug!(path = %path, "no mounted Thing for a Nest fact")
                        }
                    }
                }
                NestEffect::RemoveThing { key } => {
                    if let Some(handle) = rt.thing(self.bus_path(&key)) {
                        if let Err(err) = rt.ctx().unmount_owned(handle.path()) {
                            tracing::warn!(path = %handle.path(), error = %err, "Could not unmount a removed Nest device");
                        }
                    }
                }
                NestEffect::Acknowledge { ack_ids: ids } => ack_ids.extend(ids),
                NestEffect::Diagnostic { code, message } => {
                    tracing::warn!(code = %code, message = %message, "The Google Nest service reported a problem");
                }
                NestEffect::Rejected { code, message } => {
                    tracing::warn!(code = %code, message = %message, "unexpected Nest rejection during a poll");
                }
                NestEffect::SendCommand { .. } => {
                    tracing::debug!("ignoring a command effect during a poll");
                }
            }
        }
        ack_ids
    }

    fn transport_failed(
        &self,
        rt: &AdapterRuntime,
        purpose: RequestPurpose,
        err: &dyn std::fmt::Display,
    ) {
        let input = NestInput::TransportFailed {
            purpose,
            message: err.to_string(),
        };
        let (mut state, effects) = self.codec.reduce(&self.snapshot().state, input);
        self.apply_effects(rt, &mut state, effects);
    }

    fn apply_listing(
        &self,
        rt: &AdapterRuntime,
        state: &mut NestState,
        body: &[u8],
        current: impl Fn(&str) -> bool,
    ) {
        let mut effects = Vec::new();
        let complete = self.codec.apply_devices(state, &mut effects, body, current);
        let expected = state.slots.len();
        self.apply_effects(rt, state, effects);
        // A failed mount rolls back its slot. Retry completion on a later poll.
        if complete && !state.inventory_claimed && state.slots.len() == expected {
            rt.inventory_complete();
            state.inventory_claimed = true;
        }
    }

    async fn fetch_devices(&self, rt: &AdapterRuntime) -> Option<Vec<u8>> {
        match self.request(rt, &self.codec.devices_request()).await {
            Ok(response) => {
                rt.connected();
                Some(response.body)
            }
            Err(err) => {
                rt.not_connected(&err);
                self.transport_failed(rt, RequestPurpose::Devices, &err);
                None
            }
        }
    }

    async fn poll_devices_once(&self, rt: &AdapterRuntime) -> bool {
        let stamp = self.snapshot().stamp;
        let Some(body) = self.fetch_devices(rt).await else {
            return false;
        };
        self.submit(Update::Devices { body, stamp }).await.is_ok()
    }

    /// Performs one Pub/Sub pull and acknowledges whatever it received.
    async fn poll_pubsub_once(&self, rt: &AdapterRuntime) -> bool {
        let Some(subscription) = self.config.pubsub_subscription.as_deref() else {
            return true;
        };
        let request = match self
            .codec
            .pubsub_pull_request(subscription, self.config.max_messages)
        {
            Ok(request) => request,
            Err(err) => {
                self.transport_failed(rt, RequestPurpose::PubSubPull, &err);
                return false;
            }
        };
        let body = match self.request(rt, &request).await {
            Ok(response) => response.body,
            Err(err) => {
                self.transport_failed(rt, RequestPurpose::PubSubPull, &err);
                return false;
            }
        };
        let (ack, received) = oneshot::channel();
        if self.submit(Update::Events { body, ack }).await.is_err() {
            return false;
        }
        let Ok(ack_ids) = received.await else {
            return false;
        };
        if !ack_ids.is_empty() {
            match self.codec.pubsub_ack_request(subscription, &ack_ids) {
                Ok(request) => {
                    if let Err(err) = self.request(rt, &request).await {
                        self.transport_failed(rt, RequestPurpose::PubSubAck, &err);
                    }
                }
                Err(err) => {
                    self.transport_failed(rt, RequestPurpose::PubSubAck, &err);
                }
            }
        }
        true
    }
}

fn names(tags: &[SchemaTag]) -> Vec<SchemaName> {
    tags.iter()
        .filter_map(|tag| SchemaName::parse(tag.as_str()).ok())
        .collect()
}

fn schema_name(tag: &str) -> SdkResult<SchemaName> {
    SchemaName::parse(tag).map_err(|err| SdkError::handler("invalid_schema", err.to_string()))
}

fn schema_tag(name: &SchemaName) -> SdkResult<SchemaTag> {
    SchemaTag::new(name.as_str())
        .map_err(|err| SdkError::handler("invalid_schema", err.to_string()))
}

fn relative_key(path: &str, prefix: &str) -> SdkResult<ThingKey> {
    let stripped = path
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or_else(|| {
            SdkError::handler("unknown_thing", format!("{path} is not under {prefix}"))
        })?;
    ThingKey::new(stripped).map_err(|err| SdkError::handler("unknown_thing", err.to_string()))
}

async fn handle_command(req: RequestContext, shared: Arc<Shared>) -> SdkResult<HandlerResponse> {
    let key = relative_key(req.path().as_str(), &shared.config.owned_prefix)?;
    let schema = schema_tag(req.schema())?;
    let plans = shared
        .codec
        .plan_command(&shared.snapshot().state, &key, &schema, req.payload())
        .map_err(|err| SdkError::handler(err.code(), err.to_string()))?;
    if plans.is_empty() {
        // A display preference needs no cloud write and must not supersede
        // a command already in flight or advance the event timestamp fence.
        return shared.command_response(&key);
    }

    let (reply, started) = oneshot::channel();
    shared
        .submit(Update::Start {
            key: key.clone(),
            reply,
        })
        .await?;
    let mut stamp = started.await.map_err(|_| stopped())?;
    let mut plans = plans.into_iter();
    while let Some(plan) = plans.next() {
        let result = shared
            .request(&req.runtime, &plan.request)
            .await
            .inspect_err(|err| {
                shared.transport_failed(&req.runtime, RequestPurpose::Command, err);
            });
        let (reply, settled) = oneshot::channel();
        shared
            .submit(Update::Command {
                req: Box::new(req.clone()),
                plan: Box::new(plan),
                stamp,
                result,
                more: !plans.as_slice().is_empty(),
                reply,
            })
            .await?;
        let Some(next) = settled.await.map_err(|_| stopped())?? else {
            break;
        };
        stamp = next;
    }
    shared.command_response(&key)
}

/// HTTP Date has whole-second precision. Events in the same second still apply.
fn google_date_ms(response: &EgressResponse) -> Option<i64> {
    let (_, date) = response
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("date"))?;
    chrono::DateTime::parse_from_rfc2822(date)
        .ok()
        .map(|time| time.timestamp_millis())
}

async fn sleep_or_shutdown(rt: &AdapterRuntime, duration: Duration) -> bool {
    if rt.is_shutdown() {
        return false;
    }
    let mut shutdown = rt.shutdown();
    tokio::select! {
        changed = shutdown.changed() => {
            let _ = changed;
            false
        }
        () = tokio::time::sleep(duration) => !rt.is_shutdown(),
    }
}

async fn device_loop(rt: AdapterRuntime, shared: Arc<Shared>) {
    let base = duration_millis(shared.config.poll_interval);
    let cap = duration_millis(MAX_POLL_INTERVAL);
    let mut failures = 0u32;
    let mut first = !shared.snapshot().state.polled;
    loop {
        if !first {
            let delay = codec::backoff_delay_ms(base, failures, cap);
            if !sleep_or_shutdown(&rt, Duration::from_millis(delay)).await {
                break;
            }
        }
        first = false;
        if rt.is_shutdown() {
            break;
        }
        if shared.poll_devices_once(&rt).await {
            failures = 0;
        } else {
            failures = failures.saturating_add(1);
        }
    }
}

async fn pubsub_loop(rt: AdapterRuntime, shared: Arc<Shared>) {
    if !shared.config.has_pubsub() {
        return;
    }
    let base = duration_millis(shared.config.pubsub_poll_interval);
    let cap = duration_millis(MAX_PUBSUB_POLL_INTERVAL);
    let mut failures = 0u32;
    loop {
        if rt.is_shutdown() {
            break;
        }
        if shared.poll_pubsub_once(&rt).await {
            failures = 0;
        } else {
            failures = failures.saturating_add(1);
        }
        let delay = codec::backoff_delay_ms(base, failures, cap);
        if !sleep_or_shutdown(&rt, Duration::from_millis(delay)).await {
            break;
        }
    }
}

/// Mounts the codec against an empty, fail-closed in-memory vault.
///
/// Kept as a convenience entrypoint for hosts that have not yet wired their shared `VaultStore`.
/// Because that vault holds no sealed credential, every request fails closed with
/// `egress_denied` or `secret_not_found` rather than leaking a token. Real deployments must pass
/// their host-owned broker to [`build_nest_adapter_with_broker`].
///
/// # Errors
///
/// [`SdkError`] from [`NestConfig::validate`], schema validation, or building the adapter app.
pub fn build_nest_adapter(config: NestConfig) -> SdkResult<Arc<AdapterApp>> {
    let broker = Arc::new(EgressBroker::new(Arc::new(
        wrath_adapter_vault::VaultStore::in_memory(),
    )));
    build_nest_adapter_with_broker(config, broker)
}

/// Mounts the codec against a vault egress broker the caller owns.
///
/// # Errors
///
/// [`SdkError`] from [`NestConfig::validate`], schema validation, or building the adapter app.
pub fn build_nest_adapter_with_broker(
    config: NestConfig,
    broker: Arc<EgressBroker>,
) -> SdkResult<Arc<AdapterApp>> {
    config.validate()?;
    let codec = config.codec()?;
    let registered = nest_schemas_with_history(config.event_history);
    validate_schemas(&registered)?;
    let egress_hosts = if config.egress_hosts.is_empty() {
        config.derived_egress_hosts()?
    } else {
        config.egress_hosts.clone()
    };
    if egress_hosts.is_empty() {
        return Err(config_error(
            "invalid_egress_host",
            "at least one egress host is required",
        ));
    }

    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let glob = format!("{prefix}/**");
    let shared = Arc::new(Shared::new(codec, config, broker));

    // A loopback origin is only reachable under `LocalOnly`: the broker blocks a restricted
    // address even when a host pattern matches it, which is exactly the SSRF guarantee we want.
    // Production origins stay on `HostPattern`.
    let all_loopback = egress_hosts.iter().all(|host| is_loopback_host(host));
    let egress = if all_loopback {
        EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.0/8".to_string(), "::1/128".to_string()],
        }
    } else {
        EgressRule::HostPattern {
            hosts: egress_hosts,
        }
    };
    let mut builder = AdapterApp::builder(&shared.config.name, &shared.config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .register_schemas(registered)
        .egress(egress)
        .secret_opaque(shared.config.secret_handle.clone());

    for tag in EMITTED_TAGS {
        builder = builder.emit_schema(schema_name(tag)?);
    }
    builder = builder.accept_schema(schemas::thermostat());
    let handler_shared = Arc::clone(&shared);
    builder = builder.on_request_json(
        &glob,
        SchemaPattern::Exact(schemas::thermostat()),
        move |req| {
            let shared = Arc::clone(&handler_shared);
            async move { handle_command(req, shared).await }
        },
    )?;

    let init_shared = Arc::clone(&shared);
    let run_shared = Arc::clone(&shared);
    let app = builder
        .on_init(move |rt| {
            let shared = Arc::clone(&init_shared);
            async move {
                let mut state = NestState::default();
                if let Some(body) = shared.fetch_devices(&rt).await {
                    shared.apply_listing(&rt, &mut state, &body, |_| true);
                }
                shared.initialize(state);
                Ok(())
            }
        })
        .on_run(move |rt| {
            let shared = Arc::clone(&run_shared);
            async move {
                let mut fence = StateFence::new();
                let (mut runner, mut next) = shared.start()?;
                let device = device_loop(rt.clone(), Arc::clone(&shared));
                let events = pubsub_loop(rt.clone(), Arc::clone(&shared));
                let polls = async {
                    tokio::join!(device, events);
                };
                tokio::pin!(polls);
                loop {
                    tokio::select! {
                        () = &mut polls => break,
                        Some(update) = runner.rx.recv() => {
                            shared.apply_update(&rt, &mut next, &mut fence, update, &runner.tx);
                        }
                    }
                }
                Ok(())
            }
        })
        .build()?;

    Ok(Arc::new(app))
}

/// Google's production API origin always speaks `https`. A plain `http` origin is accepted only
/// when it is loopback, so a simulated SDM service in a test can be reached without weakening a
/// deployment's transport guarantee.
fn validate_base_url(raw: &str, label: &str) -> SdkResult<()> {
    let url = Url::parse(raw)
        .map_err(|err| config_error("invalid_base_url", &format!("{label} is invalid: {err}")))?;
    match url.scheme() {
        "https" => {}
        "http" => {
            let host = url
                .host_str()
                .ok_or_else(|| config_error("invalid_base_url", &format!("{label} has no host")))?;
            if !is_loopback_host(host) {
                return Err(config_error(
                    "insecure_base_url",
                    &format!("{label} must use https unless it is loopback"),
                ));
            }
        }
        _ => {
            return Err(config_error(
                "invalid_base_url",
                &format!("{label} must use http or https"),
            ));
        }
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(config_error(
            "invalid_base_url",
            &format!("{label} must include a host"),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(config_error(
            "invalid_base_url",
            &format!("{label} must not embed credentials"),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(config_error(
            "invalid_base_url",
            &format!("{label} must not include a query or fragment"),
        ));
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    // Only a loopback IP literal can satisfy both halves of the broker's check: the hostname
    // allowlist and the restricted-address rule. `localhost` resolves to a restricted address
    // that a `HostPattern` may not reach, so it is deliberately not accepted here.
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn config_error(code: &str, message: &str) -> SdkError {
    SdkError::handler(code, message)
}

fn secret_name(handle: &str) -> &str {
    handle.strip_prefix(SECRET_SCHEME).unwrap_or(handle)
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn valid_segment(raw: &str) -> bool {
    !raw.is_empty()
        && raw != "."
        && raw != ".."
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_prefix(raw: &str) -> bool {
    raw.len() > 1
        && raw.starts_with('/')
        && !raw.ends_with('/')
        && raw[1..].split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        })
}

fn valid_host_pattern(raw: &str) -> bool {
    !raw.is_empty()
        && raw != "*"
        && raw.len() <= MAX_HOST_PATTERN_LEN
        && raw.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'-' | b'_' | b'*' | b':' | b'[' | b']')
        })
}

/// The adapter identifier, re-exported so a host does not need a second import.
pub const NEST_ADAPTER_ID: &str = ADAPTER_ID;

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> NestConfig {
        NestConfig::new("example-project").with_secret_handle("secret://nest-oauth")
    }

    fn test_shared() -> Shared {
        let config = base_config();
        let broker = Arc::new(EgressBroker::new(Arc::new(
            wrath_adapter_vault::VaultStore::in_memory(),
        )));
        Shared::new(config.codec().unwrap(), config, broker)
    }

    #[tokio::test]
    async fn failed_mount_retries_with_all_facts_and_removal_unmounts_the_path() -> SdkResult<()> {
        use wrath_adapter_sdk::wrath_core::Path;
        use wrath_adapter_sdk::TestHarness;
        let harness = TestHarness::new();
        let bus = harness.bus().clone();
        let app = AdapterApp::builder("nest", "/nest")?
            .register_schemas(nest_schemas())
            .emit_schemas(nest_schemas().into_iter().map(|schema| schema.name))
            .accept_schema(schemas::thermostat())
            .on_init(move |rt| {
                let bus = bus.clone();
                async move {
                    let mut shared = test_shared();
                    let body = br#"{"devices":[{"name":"enterprises/example-project/devices/device-1","type":"sdm.devices.types.THERMOSTAT","traits":{"sdm.devices.traits.ThermostatMode":{"mode":"HEAT"}}}]}"#;
                    let mut state = NestState::default();
                    let path = Path::new("/nest/thermostat/0")?;
                    for prefix in ["/outside", "/nest"] {
                        shared.config.owned_prefix = prefix.into();
                        let mut effects = Vec::new();
                        shared.codec.apply_devices(&mut state, &mut effects, body, |_| true);
                        assert!(effects.iter().any(|e| matches!(e, NestEffect::MountThing { .. })));
                        assert!(effects.iter().any(|e| matches!(e, NestEffect::EmitFact { schema, .. } if schema.as_str() == THERMOSTAT_SCHEMA_TAG)));
                        shared.apply_effects(&rt, &mut state, effects);
                        assert_eq!(state.slots.len(), usize::from(prefix == "/nest"));
                        assert_eq!(bus.paths().resolve(&path).is_some(), prefix == "/nest");
                    }
                    shared.apply_effects(&rt, &mut state, vec![NestEffect::RemoveThing { key: ThingKey::new("thermostat/0").unwrap() }]);
                    assert!(bus.paths().resolve(&path).is_none());
                    Ok(())
                }
            }).build()?;
        harness.mount_app(Arc::new(app)).await?;
        harness.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn command_facts_use_their_own_device_and_keep_request_causality() -> SdkResult<()> {
        use serde_json::json;
        use wrath_adapter_sdk::TestHarness;

        let shared = test_shared();
        let source = "/nest/thermostat/0";
        let target = "/nest/thermostat/1";
        let app = AdapterApp::builder("nest", "/nest")?
            .register_schema(schemas::thermostat_schema())
            .mount_thing(
                source,
                vec![schemas::thermostat()],
                vec![schemas::thermostat()],
            )?
            .mount_thing(target, vec![schemas::thermostat()], vec![])?
            .on_request_json(
                source,
                SchemaPattern::Exact(schemas::thermostat()),
                move |req| {
                    let result = shared.apply_command_effects(
                        &req,
                        vec![NestEffect::EmitFact {
                            key: ThingKey::new("thermostat/1").unwrap(),
                            schema: SchemaTag::new(THERMOSTAT_SCHEMA_TAG).unwrap(),
                            payload: json!({"mode":"cool"}),
                        }],
                    );
                    async move {
                        result?;
                        Ok(HandlerResponse::json(json!({"mode":"heat"})))
                    }
                },
            )?
            .build()?;
        let harness = TestHarness::new();
        let _handle = harness.mount_app(Arc::new(app)).await?;
        let response = harness
            .request(source, schemas::thermostat(), json!({"mode":"heat"}))
            .await?;
        let fact = harness
            .next_fact_matching("/nest/**", schemas::thermostat(), Duration::from_secs(2))
            .await?;
        assert_eq!(fact.path.as_str(), target);
        assert_eq!(fact.payload["mode"], "cool");
        assert_eq!(fact.causality.trace_id, response.causality.trace_id);
        assert!(fact.causality.caused_by.is_some());
        harness.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn requests_queue_between_init_and_run_on_each_start() {
        let shared = test_shared();
        for _ in 0..2 {
            shared.initialize(NestState::default());
            let key = ThingKey::new("thermostat/0").unwrap();
            let (reply, _started) = oneshot::channel();
            shared
                .submit(Update::Start {
                    key: key.clone(),
                    reply,
                })
                .await
                .unwrap();
            let (mut runner, _) = shared.start().unwrap();
            assert!(shared.start().is_err());
            assert!(
                matches!(runner.rx.try_recv(), Ok(Update::Start { key: queued, .. }) if queued == key)
            );
            drop(runner);
            assert!(matches!(
                shared.published.borrow().phase,
                SharedPhase::Stopped
            ));
        }
        shared.initialize(NestState::default());
        let (old, _) = shared.start().unwrap();
        shared.initialize(NestState::default());
        drop(old);
        assert!(shared.start().is_ok());
    }

    #[test]
    fn a_command_uses_only_the_cloud_date_for_event_ordering() {
        let mut response = EgressResponse {
            status: 200,
            headers: vec![],
            body: vec![],
        };
        assert_eq!(google_date_ms(&response), None);
        response.headers.push(("Date".into(), "unknown".into()));
        assert_eq!(google_date_ms(&response), None);
        response.headers[0].1 = "Fri, 02 Jan 2026 03:04:05 GMT".into();
        assert_eq!(
            google_date_ms(&response),
            crate::sdm::timestamp_millis("2026-01-02T03:04:05Z")
        );
    }

    #[test]
    fn defaults_are_production_and_valid() {
        let config = base_config();
        assert_eq!(config.api_base_url, DEFAULT_API_BASE_URL);
        assert_eq!(config.pubsub_base_url, DEFAULT_PUBSUB_BASE_URL);
        config.validate().expect("defaults are valid");
        assert_eq!(
            config.derived_egress_hosts().expect("hosts"),
            vec![
                "pubsub.googleapis.com".to_string(),
                "smartdevicemanagement.googleapis.com".to_string()
            ]
        );
    }

    #[test]
    fn a_raw_token_is_refused_as_a_secret_handle() {
        let config =
            NestConfig::new("example-project").with_secret_handle("raw-token-pasted-into-config");
        assert!(config.validate().is_err());
        let config = NestConfig::new("example-project").with_secret_handle("secret://a/b");
        assert!(config.validate().is_err());
    }

    #[test]
    fn a_public_plain_http_origin_is_refused() {
        let config =
            base_config().with_api_base_url("http://smartdevicemanagement.googleapis.com/v1");
        assert!(config.validate().is_err());
        let config = base_config().with_api_base_url("http://127.0.0.1:1234/v1");
        config
            .validate()
            .expect("loopback http is allowed for tests");
    }

    #[test]
    fn a_traversal_subscription_is_refused() {
        let config =
            base_config().with_pubsub_subscription("projects/example-project/subscriptions/../x");
        assert!(config.validate().is_err());
        let config = base_config()
            .with_pubsub_subscription("projects/example-project/subscriptions/nest-events");
        config.validate().expect("valid subscription");
        assert!(config.has_pubsub());
    }

    #[test]
    fn intervals_are_clamped_and_a_mutated_field_is_refused() {
        let config = base_config().with_poll_interval(Duration::from_millis(1));
        assert_eq!(config.poll_interval, MIN_POLL_INTERVAL);
        let mut config = base_config().with_pubsub_poll_interval(Duration::from_millis(1));
        assert_eq!(config.pubsub_poll_interval, MIN_PUBSUB_POLL_INTERVAL);
        config.poll_interval = Duration::ZERO;
        assert!(config.validate().is_err());
    }

    #[test]
    fn every_projected_schema_is_standard_and_present() {
        let schemas = nest_schemas();
        validate_schemas(&schemas).expect("the default schema set is valid");
        assert_eq!(schemas.len(), EMITTED_TAGS.len());
    }

    #[test]
    fn a_short_egress_allowlist_is_refused() {
        let config = base_config().with_egress_hosts(["not a host"]);
        assert!(config.validate().is_err());
    }
}
