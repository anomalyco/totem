//! The thin imperative shell around the pure Sonos codec.
//!
//! Everything a value cannot express lives here, and nothing else does:
//!
//! - the `reqwest` client that performs the [`SoapCall`](crate::soap::SoapCall)s the codec
//!   planned, against URLs the pure [`endpoint`](crate::endpoint) module validated;
//! - the local GENA callback listener that receives `NOTIFY` requests, decodes them with
//!   [`gena`](crate::gena) and folds the result into the same reducer a poll would feed;
//! - the poll loop, the subscription lifecycle and the adapter's manifest;
//! - mounting things and turning [`ThingDelta`]s into bus facts.
//!
//! No protocol parsing, no state reduction and no command encoding happens here: this module
//! decides *when* to do something, never *what* it means.
//!
//! # Egress and SSRF
//!
//! Every request URL is built by [`endpoint::control_url`] from a validated local host and a
//! fixed path, and is then checked again against the adapter's own
//! [`EgressPolicy`](wrath_adapter_sdk::http::EgressPolicy) before a socket is opened. A
//! configuration that names a public host, a link-local metadata address or a userinfo-carrying
//! URL is refused at build time, so the shell never has to decide whether a target is safe.
//!
//! # An older answer never overwrites a newer one
//!
//! A command is answered with an empty acknowledgement; what the speaker then is arrives as its
//! GENA event, or with the next poll. The poll loop, request handlers and the callback listener
//! run side by side, so two orderings need guarding:
//!
//! - A poll round that read a speaker before a command, or before an event, can finish after
//!   the event was published. Every poll read is stamped per speaker in the SDK's
//!   [`StateFence`]; a command, and an accepted event, count as writes to that speaker, and the
//!   poll answers they make stale are not folded in.
//! - Events arrive on separate connections and can be handled out of order. Each carries the
//!   subscription's `SEQ` number; an event older than one already folded in for its
//!   subscription is acknowledged and dropped.
//!
//! One task owns the reducer, subscriptions and fence. It publishes snapshots and facts in
//! fold order while SOAP and GENA requests run concurrently.
//!
//! # Taint
//!
//! Track titles, artists and room names are written by whoever controls the speaker. Every fact
//! this shell emits therefore carries `Origin::ExternalUntrusted`, so vendor text can never be
//! laundered into trustworthy local state.
//!
//! # `media.announce@1` is Critical
//!
//! An announcement interrupts whatever a household is listening to and can sound like a doorbell
//! or an intercom. Its schema is therefore
//! [`SafetyClass::Critical`](wrath_adapter_sdk::wrath_core::SafetyClass::Critical), which means a
//! speaker thing that must be able to announce has to be pinned by the host: an unpinned
//! path-glob `Allow` on a newly mounted Critical thing is downgraded to `Ask`, and an `Ask` on an
//! emit cannot suspend.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::routing::any;
use axum::Router;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use wrath_adapter_media::schema::MediaCommand;
use wrath_adapter_sdk::app::{
    AdapterApp, AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext,
};
use wrath_adapter_sdk::error::{SdkError, SdkResult};
use wrath_adapter_sdk::http::EgressPolicy;
use wrath_adapter_sdk::names;
use wrath_adapter_sdk::pure::{AlgebraError, PureReducer, SchemaTag, ThingDelta, ThingKey};
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, Event, Origin, SafetyClass, Schema,
    SchemaName, SchemaPattern,
};
use wrath_adapter_sdk::{FenceStamp, StateFence};

use crate::codec::{
    self, AnnounceCommand, AnnouncementPlan, ControlCommand, SonosCodec, SonosInput, SonosState,
};
use crate::endpoint::{self, SpeakerLocation};
use crate::gena;
use crate::schema;
use crate::soap::{self, SoapCall, SoapOutcome, SoapService};
use crate::topology::ZoneGroup;

mod subscriptions;
use subscriptions::Subscriptions;

/// Default adapter name, also the last segment of its derived principal.
pub const DEFAULT_NAME: &str = "sonos";
/// Default prefix this adapter owns on the bus.
pub const DEFAULT_OWNED_PREFIX: &str = "/sonos";
/// Path the GENA callback listener serves.
pub const CALLBACK_PATH: &str = "/gena";
/// Default per-request timeout for a local speaker.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Default interval between poll rounds.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(30);
/// Shortest poll interval accepted.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Largest response body read from a speaker, in bytes.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Largest `NOTIFY` body accepted, in bytes.
pub const MAX_NOTIFY_BYTES: usize = 256 * 1024;
/// Egress CIDRs a local speaker household typically lives on.
///
/// `192.168.0.0/16` is one of the three RFC 1918 private blocks and is never a real host address,
/// so a host that starts from this placeholder gets a manifest that validates and still cannot
/// reach the public internet. A deployment should narrow it to its own subnet.
pub const DEFAULT_DEVICE_CIDRS: &[&str] = &["192.168.0.0/16"];

/// Descriptor for `media_player@1` (retained, [`SafetyClass::Standard`]).
///
/// This is byte-for-byte the descriptor `wrath-adapter-media` registers, because the core refuses
/// a second registration of one schema name that disagrees with the first. `tests/` asserts the
/// two stay identical.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn media_player_schema() -> SdkResult<Schema> {
    Ok(Schema::new(
        media_player_schema_name()?,
        schema::media_player_json_schema(),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized media player state and control"))
}

/// Descriptor for `media.announce@1` (retained, **[`SafetyClass::Critical`]**).
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn announce_schema() -> SdkResult<Schema> {
    Ok(
        Schema::new(announce_schema_name()?, schema::announce_json_schema())
            .with_retained(true)
            .with_safety(SafetyClass::Critical)
            .with_description(
                "Announcement lifecycle facts and requests for one speaker (SafetyClass::Critical)",
            ),
    )
}

/// Descriptor for `speaker.group@1` (retained, [`SafetyClass::Standard`]).
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn group_schema() -> SdkResult<Schema> {
    Ok(
        Schema::new(group_schema_name()?, schema::group_json_schema())
            .with_retained(true)
            .with_safety(SafetyClass::Standard)
            .with_description("One zone group: coordinator, members and room span"),
    )
}

/// Descriptor for `sonos.control@1` (non-retained, [`SafetyClass::Standard`]).
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn control_schema() -> SdkResult<Schema> {
    Ok(
        Schema::new(control_schema_name()?, schema::control_json_schema())
            .with_retained(false)
            .with_safety(SafetyClass::Standard)
            .with_description("Sonos transport extensions: seek, group membership and play_uri"),
    )
}

/// Descriptor for `sonos.status@1` (retained, [`SafetyClass::Standard`]).
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn status_schema() -> SdkResult<Schema> {
    Ok(
        Schema::new(status_schema_name()?, schema::status_json_schema())
            .with_retained(true)
            .with_safety(SafetyClass::Standard)
            .with_description("The Sonos adapter's own speakers, subscriptions and announcements"),
    )
}

/// Every schema this adapter registers, in a stable order.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects one of this crate's constant schema tags.
pub fn sonos_schemas() -> SdkResult<Vec<Schema>> {
    Ok(vec![
        media_player_schema()?,
        announce_schema()?,
        group_schema()?,
        control_schema()?,
        status_schema()?,
        names::name_schema(),
    ])
}

/// Parsed schema name for `media_player@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn media_player_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::MEDIA_PLAYER_SCHEMA_TAG)
}

/// Parsed schema name for `media.announce@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn announce_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::ANNOUNCE_SCHEMA_TAG)
}

/// Parsed schema name for `speaker.group@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn group_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::GROUP_SCHEMA_TAG)
}

/// Parsed schema name for `sonos.control@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn control_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::CONTROL_SCHEMA_TAG)
}

/// Parsed schema name for `sonos.status@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn status_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::STATUS_SCHEMA_TAG)
}

/// One speaker the adapter talks to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeakerEndpoint {
    /// The speaker identifier (`RINCON_…`), which is also its thing key segment.
    pub id: String,
    /// The speaker's host, validated as local by [`SonosConfig::validate`].
    pub host: String,
    /// The speaker's UPnP port, normally [`endpoint::DEFAULT_SONOS_PORT`].
    pub port: u16,
}

impl SpeakerEndpoint {
    /// Creates an endpoint on the default Sonos port.
    #[must_use]
    pub fn new(id: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            host: host.into(),
            port: endpoint::DEFAULT_SONOS_PORT,
        }
    }

    /// Creates an endpoint on an explicit port.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// The validated location of one control endpoint on this speaker.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when the host or port is refused by the pure validator.
    pub fn control_url(&self, path: &str) -> SdkResult<String> {
        endpoint::control_url(&self.host, self.port, path)
            .map_err(|err| SdkError::Protocol(err.to_string()))
    }
}

/// The usual Sonos deployment, expressed as one value.
///
/// Every field is host policy: the adapter's name, the prefix it owns, the speakers it may reach,
/// where its GENA callback listens, how often it polls and which extra hosts an announcement or
/// `play_uri` request may name. The codec sees none of it.
#[derive(Debug, Clone)]
pub struct SonosConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// The speakers this instance talks to.
    pub speakers: Vec<SpeakerEndpoint>,
    /// Where the GENA callback listener binds. Port `0` picks an ephemeral port.
    pub callback_bind: SocketAddr,
    /// The local address advertised to speakers in the `CALLBACK` header.
    pub callback_host: String,
    /// Whether to subscribe to GENA events at all.
    pub subscribe_events: bool,
    /// Interval between poll rounds.
    pub poll_interval: Duration,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// Extra hosts an announcement or `play_uri` URI may name beyond local ones.
    pub allowed_uri_hosts: Vec<String>,
    /// Egress CIDRs declared in the manifest and enforced on every request.
    pub egress_cidrs: Vec<String>,
}

impl SonosConfig {
    /// Creates a configuration for a set of speakers with Sonos defaults.
    ///
    /// Defaults: name [`DEFAULT_NAME`], owned prefix [`DEFAULT_OWNED_PREFIX`], no GENA
    /// subscription, a 30 second poll interval, a five second request timeout, no extra URI hosts
    /// and [`DEFAULT_DEVICE_CIDRS`].
    ///
    /// # Errors
    ///
    /// Whatever [`SonosConfig::validate`] reports.
    pub fn new<I: IntoIterator<Item = SpeakerEndpoint>>(speakers: I) -> SdkResult<Self> {
        let config = Self {
            name: DEFAULT_NAME.to_owned(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_owned(),
            speakers: speakers.into_iter().collect(),
            callback_bind: SocketAddr::from(([0, 0, 0, 0], 0)),
            callback_host: "127.0.0.1".to_owned(),
            subscribe_events: false,
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            allowed_uri_hosts: Vec::new(),
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_owned())
                .collect(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the adapter name and, with it, the derived principal.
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

    /// Adds one speaker.
    #[must_use]
    pub fn with_speaker(mut self, speaker: SpeakerEndpoint) -> Self {
        self.speakers.push(speaker);
        self
    }

    /// Declares where the GENA callback listens and which local address it advertises.
    #[must_use]
    pub fn with_callback(mut self, bind: SocketAddr, advertised_host: impl Into<String>) -> Self {
        self.callback_bind = bind;
        self.callback_host = advertised_host.into();
        self
    }

    /// Enables or disables GENA event subscriptions.
    #[must_use]
    pub fn with_events(mut self, enabled: bool) -> Self {
        self.subscribe_events = enabled;
        self
    }

    /// Sets the poll interval, clamped to at least [`MIN_POLL_INTERVAL`].
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(MIN_POLL_INTERVAL);
        self
    }

    /// Sets the per-request timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Allows one extra host in an announcement or `play_uri` URI.
    #[must_use]
    pub fn with_allowed_uri_host(mut self, host: impl Into<String>) -> Self {
        self.allowed_uri_hosts.push(host.into());
        self
    }

    /// Replaces the egress CIDRs declared in the manifest.
    #[must_use]
    pub fn with_egress_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.egress_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// The callback URL advertised to speakers for a listener on `port`.
    #[must_use]
    pub fn callback_url(&self, port: u16) -> String {
        format!(
            "http://{}:{port}{CALLBACK_PATH}",
            endpoint_host_literal(&self.callback_host)
        )
    }

    /// Re-checks every rule [`SonosConfig::new`] enforces.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when there is no speaker, when a speaker identifier, host or port
    /// is refused by the pure validator, when the callback host is not local, or when the
    /// adapter name or owned prefix is not a usable path.
    pub fn validate(&self) -> SdkResult<()> {
        if self.name.trim().is_empty() {
            return Err(SdkError::Protocol(
                "adapter name must not be empty".to_owned(),
            ));
        }
        if !self.owned_prefix.starts_with('/') {
            return Err(SdkError::Protocol(
                "owned_prefix must start with '/'".to_owned(),
            ));
        }
        if self.speakers.is_empty() {
            return Err(SdkError::Protocol(
                "at least one speaker must be configured".to_owned(),
            ));
        }
        for speaker in &self.speakers {
            codec::validate_speaker_id(&speaker.id)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;
            endpoint::validate_host(&speaker.host)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;
            endpoint::validate_port(speaker.port)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;
        }
        endpoint::validate_host(&self.callback_host)
            .map_err(|err| SdkError::Protocol(err.to_string()))?;
        if self.egress_cidrs.is_empty() {
            return Err(SdkError::Protocol(
                "egress_cidrs must not be empty for a network adapter".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Shared configuration and read-only views of the current run.
struct Shell {
    state: watch::Sender<Arc<SonosState>>,
    commands: watch::Sender<Option<mpsc::Sender<Message>>>,
    callback_addr: watch::Sender<Option<SocketAddr>>,
    endpoints: BTreeMap<String, SpeakerEndpoint>,
    client: reqwest::Client,
    policy: EgressPolicy,
    config: SonosConfig,
    accepted: Vec<SchemaName>,
}

enum Message {
    Start(AdapterRuntime<Arc<Shell>>, TcpListener, oneshot::Sender<()>),
    Begin(String, oneshot::Sender<FenceStamp>),
    Settle(
        String,
        FenceStamp,
        Vec<SonosInput>,
        oneshot::Sender<SdkResult<()>>,
    ),
    Announce(Box<SonosInput>, oneshot::Sender<SdkResult<()>>),
    Notify(
        gena::NotifyHeaders,
        gena::LastChange,
        oneshot::Sender<StatusCode>,
    ),
}

fn stopped() -> SdkError {
    SdkError::Disconnected("Sonos adapter stopped".to_owned())
}

impl Shell {
    async fn request<T>(
        &self,
        message: impl FnOnce(oneshot::Sender<T>) -> Message,
    ) -> SdkResult<T> {
        let commands = self.commands.borrow().clone().ok_or_else(stopped)?;
        let (tx, rx) = oneshot::channel();
        commands.send(message(tx)).await.map_err(|_| stopped())?;
        rx.await.map_err(|_| stopped())
    }

    /// The endpoint of one speaker.
    fn endpoint(&self, id: &str) -> SdkResult<&SpeakerEndpoint> {
        self.endpoints
            .get(id)
            .ok_or_else(|| SdkError::Protocol(format!("unknown speaker '{id}'")))
    }
}

/// A runnable Sonos adapter.
///
/// It is a [`Adapter`] over the SDK's [`AdapterApp`]: the manifest, schema registration, thing
/// mounting and request dispatch come from the SDK, and the I/O this crate owns is wired in
/// through the startup hook and the run loop.
pub struct SonosAdapter {
    app: AdapterApp<Arc<Shell>>,
}

impl SonosAdapter {
    /// The configuration this adapter was built from.
    #[must_use]
    pub fn config(&self) -> &SonosConfig {
        &self.app.state().config
    }

    /// Waits until schemas are registered, things are mounted and startup finished.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when startup failed, [`SdkError::Disconnected`] when the adapter
    /// stopped first.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        self.app.wait_ready().await
    }

    /// The address the GENA callback listener actually bound, once it has.
    #[must_use]
    pub fn callback_addr(&self) -> Option<SocketAddr> {
        *self.app.state().callback_addr.borrow()
    }
}

#[async_trait]
impl Adapter for SonosAdapter {
    fn manifest(&self) -> &AdapterManifest {
        self.app.manifest()
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // Each supervisor run gets a fresh inbox. Dropping the run also drops its owner
        // and cancels all in-flight polls and subscription requests.
        let shell = self.app.state();
        let (tx, mut rx) = mpsc::channel(64);
        shell.commands.send_replace(Some(tx));
        let mut subscriptions = Subscriptions::default();
        let result = tokio::select! {
            result = self.app.run(ctx, shutdown) => result,
            result = run_owner(&mut rx, &mut subscriptions) => result.map_err(CoreError::from),
        };
        shell.commands.send_replace(None);
        shell.callback_addr.send_replace(None);
        subscriptions.unsubscribe_all(shell).await;
        result
    }
}

/// Builds the adapter from a configuration.
///
/// # Errors
///
/// [`SdkError::Protocol`] for a configuration [`SonosConfig::validate`] refuses, and any
/// [`SdkError`] from building the SDK app (an unusable name, prefix or schema).
pub fn build_sonos_adapter(config: SonosConfig) -> SdkResult<SonosAdapter> {
    config.validate()?;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(config.request_timeout)
        .timeout(config.request_timeout)
        .build()
        .map_err(|err| SdkError::HttpTransport(err.to_string()))?;

    let accepted = vec![
        media_player_schema_name()?,
        announce_schema_name()?,
        control_schema_name()?,
    ];
    let mut emitted = accepted.clone();
    emitted.push(names::name());

    let endpoints: BTreeMap<String, SpeakerEndpoint> = config
        .speakers
        .iter()
        .map(|speaker| (speaker.id.clone(), speaker.clone()))
        .collect();

    let shell = Arc::new(Shell {
        state: watch::Sender::new(Arc::default()),
        commands: watch::Sender::new(None),
        callback_addr: watch::Sender::new(None),
        endpoints,
        client,
        policy: EgressPolicy::local_only(config.egress_cidrs.clone()),
        config: config.clone(),
        accepted: accepted.clone(),
    });

    let mut builder: AdapterAppBuilder<Arc<Shell>> =
        AdapterApp::builder(config.name.clone(), config.owned_prefix.clone())?
            .version(env!("CARGO_PKG_VERSION"))
            .egress_local_only(config.egress_cidrs.clone())
            .with_state(Arc::clone(&shell));

    for descriptor in sonos_schemas()? {
        builder = builder.register_schema(descriptor);
    }
    for name in [
        media_player_schema_name()?,
        announce_schema_name()?,
        group_schema_name()?,
        status_schema_name()?,
        names::name(),
    ] {
        builder = builder.emit_schema(name);
    }
    for name in accepted.clone() {
        builder = builder.accept_schema(name);
    }

    // Speakers and the adapter's own status exist before readiness, so a Critical announcement
    // thing is declared up front rather than discovered by a poll.
    for speaker in &config.speakers {
        let key = codec::speaker_key(&speaker.id).map_err(algebra)?;
        builder = builder.mount_thing(
            format!("{}/{}", config.owned_prefix, key.as_str()),
            emitted.clone(),
            accepted.clone(),
        )?;
    }
    builder = builder.mount_thing(
        format!("{}/{}", config.owned_prefix, codec::STATUS_KEY),
        vec![status_schema_name()?],
        Vec::new(),
    )?;

    let speaker_glob = format!("{}/speakers/*", config.owned_prefix);
    builder = builder
        .on_request_json(
            speaker_glob.clone(),
            SchemaPattern::Exact(media_player_schema_name()?),
            handle_media_request,
        )?
        .on_request_json(
            speaker_glob.clone(),
            SchemaPattern::Exact(announce_schema_name()?),
            handle_announce_request,
        )?
        .on_request_json(
            speaker_glob,
            SchemaPattern::Exact(control_schema_name()?),
            handle_control_request,
        )?;

    builder = builder.on_init(|runtime| async move {
        let shell = Arc::clone(runtime.state());
        let listener = TcpListener::bind(shell.config.callback_bind).await?;
        shell
            .callback_addr
            .send_replace(Some(listener.local_addr()?));
        shell
            .request(|ready| Message::Start(runtime, listener, ready))
            .await
    });

    Ok(SonosAdapter {
        app: builder.build()?,
    })
}

/// Handles a `media_player@1` request.
async fn handle_media_request(req: RequestContext<Arc<Shell>>) -> SdkResult<HandlerResponse> {
    let shell = Arc::clone(req.state());
    let key = relative_key(req.path().as_str(), &shell.config.owned_prefix)?;
    let command: MediaCommand = serde_json::from_value(req.payload().clone()).map_err(|_| {
        SdkError::handler("invalid_command", "payload is not a media_player@1 command")
    })?;

    let calls = {
        let state = shell.state.borrow().clone();
        codec::plan_media_command(&state, &key, &command).map_err(algebra)?
    };
    let speaker = codec::speaker_id_of(&key)
        .ok_or_else(|| SdkError::handler("unknown_thing", "request path is not a speaker"))?
        .to_owned();

    let performed = perform_all(&shell, &speaker, &calls).await?;
    Ok(HandlerResponse::json(json!({
        "ok": true,
        "speaker": speaker,
        "calls": performed,
    })))
}

/// Handles a `sonos.control@1` request.
async fn handle_control_request(req: RequestContext<Arc<Shell>>) -> SdkResult<HandlerResponse> {
    let shell = Arc::clone(req.state());
    let key = relative_key(req.path().as_str(), &shell.config.owned_prefix)?;
    let command: ControlCommand = serde_json::from_value(req.payload().clone()).map_err(|_| {
        SdkError::handler(
            "invalid_command",
            "payload is not a sonos.control@1 command",
        )
    })?;

    let calls = {
        let state = shell.state.borrow().clone();
        codec::plan_control(&state, &key, &command, &shell.config.allowed_uri_hosts)
            .map_err(algebra)?
    };
    let speaker = codec::speaker_id_of(&key)
        .ok_or_else(|| SdkError::handler("unknown_thing", "request path is not a speaker"))?
        .to_owned();

    let performed = perform_all(&shell, &speaker, &calls).await?;
    Ok(HandlerResponse::json(json!({
        "ok": true,
        "speaker": speaker,
        "calls": performed,
    })))
}

/// Handles a `media.announce@1` request: snapshot, play, hold, restore.
async fn handle_announce_request(req: RequestContext<Arc<Shell>>) -> SdkResult<HandlerResponse> {
    let shell = Arc::clone(req.state());
    let key = relative_key(req.path().as_str(), &shell.config.owned_prefix)?;
    let command: AnnounceCommand = serde_json::from_value(req.payload().clone()).map_err(|_| {
        SdkError::handler(
            "invalid_command",
            "payload is not a media.announce@1 command",
        )
    })?;

    let plan: AnnouncementPlan = {
        let state = shell.state.borrow().clone();
        codec::plan_announcement(&state, &key, &command, &shell.config.allowed_uri_hosts)
            .map_err(algebra)?
    };
    let speaker = plan.speaker.clone();
    let stamp = shell
        .request(|tx| Message::Begin(speaker.clone(), tx))
        .await?;
    let outcome = announce(&shell, &plan).await;
    shell
        .request(|tx| Message::Settle(speaker, stamp, Vec::new(), tx))
        .await??;
    outcome
}

/// Plays one planned announcement on its speaker and restores what was playing.
async fn announce(shell: &Arc<Shell>, plan: &AnnouncementPlan) -> SdkResult<HandlerResponse> {
    let speaker = plan.speaker.clone();

    let snapshot = match plan.snapshot.clone() {
        Some(snapshot) => snapshot,
        None => snapshot_speaker(shell, &speaker, &plan.snapshot_calls).await?,
    };

    let started =
        codec::announcement_started_input(&speaker, &plan.announcement).map_err(algebra)?;
    shell
        .request(|tx| Message::Announce(Box::new(started), tx))
        .await??;

    let mut failure: Option<String> = None;
    for call in &plan.play_calls {
        if let Err(err) = perform(shell, &speaker, call).await {
            failure = Some(err.to_string());
            break;
        }
    }

    tokio::time::sleep(Duration::from_millis(plan.announcement.duration_ms)).await;

    let mut restored = failure.is_none();
    if plan.announcement.restore {
        for call in codec::restore_calls(&snapshot) {
            if perform(shell, &speaker, &call).await.is_err() {
                restored = false;
            }
        }
    } else {
        restored = false;
    }

    let finished = codec::announcement_finished_input(&speaker, restored).map_err(algebra)?;
    shell
        .request(|tx| Message::Announce(Box::new(finished), tx))
        .await??;

    if let Some(message) = failure {
        return Err(SdkError::handler("announce_failed", message));
    }
    Ok(HandlerResponse::json(json!({
        "ok": true,
        "speaker": speaker,
        "kind": plan.announcement.kind.as_str(),
        "volume": plan.announcement.volume,
        "duration_ms": plan.announcement.duration_ms,
        "restored": restored,
    })))
}

/// Runs the snapshot queries and builds the snapshot they describe.
async fn snapshot_speaker(
    shell: &Arc<Shell>,
    speaker: &str,
    calls: &[SoapCall],
) -> SdkResult<codec::PlaybackSnapshot> {
    let mut transport = None;
    let mut position = None;
    let mut volume = None;
    let mut muted = None;

    for call in calls {
        let outcome = perform(shell, speaker, call).await?;
        match call.action.as_str() {
            "GetTransportInfo" => {
                transport = Some(soap::transport_info(&outcome).map_err(algebra)?)
            }
            "GetPositionInfo" => position = Some(soap::position_info(&outcome).map_err(algebra)?),
            "GetVolume" => volume = Some(soap::volume_percent(&outcome).map_err(algebra)?),
            "GetMute" => muted = Some(soap::mute_flag(&outcome).map_err(algebra)?),
            _ => {}
        }
    }

    let transport = transport.ok_or_else(|| {
        SdkError::Protocol("announcement snapshot did not read the transport state".to_owned())
    })?;
    let position = position.ok_or_else(|| {
        SdkError::Protocol("announcement snapshot did not read the position".to_owned())
    })?;
    Ok(codec::snapshot_from_replies(
        &transport, &position, volume, muted,
    ))
}

/// Performs a planned call list, folding whatever the replies teach into state.
async fn perform_all(shell: &Arc<Shell>, speaker: &str, calls: &[SoapCall]) -> SdkResult<usize> {
    let stamp = shell
        .request(|tx| Message::Begin(speaker.to_owned(), tx))
        .await?;
    let outcome = perform_calls(shell, speaker, calls).await;
    let (count, inputs) = match outcome {
        Ok((count, inputs)) => (Ok(count), inputs),
        Err(err) => (Err(err), Vec::new()),
    };
    shell
        .request(|tx| Message::Settle(speaker.to_owned(), stamp, inputs, tx))
        .await??;
    count
}

/// Performs planned calls in order and returns how many ran and what their replies teach.
async fn perform_calls(
    shell: &Arc<Shell>,
    speaker: &str,
    calls: &[SoapCall],
) -> SdkResult<(usize, Vec<SonosInput>)> {
    let mut inputs: Vec<SonosInput> = Vec::new();
    let mut performed = 0usize;
    for call in calls {
        let outcome = perform(shell, speaker, call).await?;
        performed += 1;
        inputs
            .extend(codec::inputs_from_outcome(speaker, &call.action, &outcome).map_err(algebra)?);
    }
    Ok((performed, inputs))
}

/// Performs one SOAP call against one speaker and parses the reply.
async fn perform(shell: &Arc<Shell>, speaker: &str, call: &SoapCall) -> SdkResult<SoapOutcome> {
    let endpoint = shell.endpoint(speaker)?;
    shell
        .policy
        .check_host_only(&endpoint.host)
        .map_err(|err| SdkError::EgressDenied(err.to_string()))?;
    let url = endpoint.control_url(call.path())?;

    let mut request = shell.client.post(&url).body(call.envelope());
    for (name, value) in call.headers() {
        request = request.header(name, value);
    }

    let response = request
        .send()
        .await
        .map_err(|err| SdkError::HttpTransport(err.without_url().to_string()))?;
    let status = response.status().as_u16();
    let body = read_capped(response, MAX_RESPONSE_BYTES).await?;
    soap::parse_response_for_status(&call.action, status, &body).map_err(algebra)
}

/// Reads a response body, refusing anything over `cap`.
async fn read_capped(mut response: reqwest::Response, cap: usize) -> SdkResult<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| SdkError::HttpTransport(err.without_url().to_string()))?
    {
        if out.len() + chunk.len() > cap {
            return Err(SdkError::PayloadTooLarge {
                limit: cap,
                actual: None,
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

struct Poll {
    answers: Vec<(Vec<String>, Vec<SonosInput>)>,
    status: SonosInput,
    error: Option<String>,
}

/// One poll round: every speaker's transport, position, volume and mute, plus the topology.
async fn poll_round(shell: Arc<Shell>) -> Poll {
    let mut answers = Vec::new();
    let mut ok = true;
    let mut failed: Option<String> = None;
    let mut reason: Option<String> = None;

    let ids: Vec<String> = shell.endpoints.keys().cloned().collect();
    for id in &ids {
        let mut inputs: Vec<SonosInput> = Vec::new();
        for call in [
            SoapCall::get_transport_info(),
            SoapCall::get_position_info(),
            SoapCall::get_volume(),
            SoapCall::get_mute(),
        ] {
            match perform(&shell, id, &call).await {
                Ok(outcome) => match codec::inputs_from_outcome(id, &call.action, &outcome) {
                    Ok(mut produced) => inputs.append(&mut produced),
                    Err(_) => {
                        ok = false;
                        failed = Some(id.clone());
                    }
                },
                Err(err) => {
                    reason.get_or_insert_with(|| err.to_string());
                    ok = false;
                    failed = Some(id.clone());
                }
            }
        }
        answers.push((vec![id.clone()], inputs));
    }

    if let Some(id) = ids.first() {
        let call = SoapCall::get_zone_group_state();
        // The topology spans every speaker, so a write to any of them makes it stale.
        match perform(&shell, id, &call).await {
            Ok(outcome) => {
                if let Ok(produced) = codec::inputs_from_outcome(id, &call.action, &outcome) {
                    answers.push((ids.clone(), produced));
                } else {
                    ok = false;
                }
            }
            Err(err) => {
                ok = false;
                reason.get_or_insert_with(|| err.to_string());
            }
        }
    }

    Poll {
        answers,
        status: if ok {
            SonosInput::PollSucceeded
        } else {
            SonosInput::PollFailed { speaker: failed }
        },
        error: (!ok)
            .then(|| reason.unwrap_or_else(|| "the device did not answer as expected".into())),
    }
}

struct Owner {
    runtime: AdapterRuntime<Arc<Shell>>,
    state: Arc<SonosState>,
    fence: StateFence,
}

impl Owner {
    fn fold(&mut self, inputs: impl IntoIterator<Item = SonosInput>) -> SdkResult<()> {
        let mut deltas = Vec::new();
        for input in inputs {
            let (next, produced) = SonosCodec::new().step(&self.state, input);
            self.state = Arc::new(next);
            deltas.extend(produced);
        }
        let shell = self.runtime.state();
        shell.state.send_replace(Arc::clone(&self.state));
        publish(shell, &self.runtime, deltas)
    }

    fn finish_poll(&mut self, stamp: FenceStamp, poll: Poll) -> SdkResult<()> {
        if let Some(reason) = poll.error {
            self.runtime.not_connected(&reason);
        } else {
            self.runtime.connected();
        }
        let mut inputs = Vec::new();
        for (speakers, answers) in poll.answers {
            if speakers.iter().all(|id| self.fence.is_current(id, stamp)) {
                inputs.extend(answers);
            }
        }
        inputs.push(poll.status);
        self.fold(inputs)
    }

    fn handle(&mut self, message: Message, subscriptions: &mut Subscriptions) {
        match message {
            Message::Begin(speaker, reply) => {
                let _ = reply.send(self.fence.command_started(&speaker));
            }
            Message::Settle(speaker, stamp, inputs, reply) => {
                let result = if self.fence.command_settled(&speaker, stamp) && !inputs.is_empty() {
                    self.fold(inputs)
                } else {
                    Ok(())
                };
                let _ = reply.send(result);
            }
            Message::Announce(input, reply) => {
                let _ = reply.send(self.fold([*input]));
            }
            Message::Notify(headers, change, reply) => {
                let _ = reply.send(self.notify(subscriptions, headers, change));
            }
            Message::Start(..) => unreachable!("startup runs once per inbox"),
        }
    }

    fn notify(
        &mut self,
        subscriptions: &mut Subscriptions,
        headers: gena::NotifyHeaders,
        change: gena::LastChange,
    ) -> StatusCode {
        let Some((speaker, seq)) = subscriptions.lookup(&headers.sid) else {
            return StatusCode::PRECONDITION_FAILED;
        };
        if seq.is_some_and(|last| gena_seq_is_older(headers.seq, last)) {
            return StatusCode::OK;
        }
        let Ok(input) = codec::inputs_from_notify(speaker, &change) else {
            return StatusCode::BAD_REQUEST;
        };
        *seq = Some(headers.seq);
        let stamp = self.fence.command_started(speaker);
        self.fence.command_settled(speaker, stamp);
        match self.fold([input]) {
            Ok(()) => StatusCode::OK,
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// Turns deltas into mounted things and bus facts.
fn publish(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    deltas: Vec<ThingDelta>,
) -> SdkResult<()> {
    for delta in deltas {
        match delta {
            ThingDelta::Upsert {
                key,
                schemas,
                state,
            } => {
                let Some(primary) = schemas.first().cloned() else {
                    continue;
                };
                let handle = ensure_mounted(shell, runtime, &key, &schemas)?;
                emit_fact(runtime, &handle, schema_name(primary.as_str())?, state)?;
            }
            ThingDelta::Emit {
                key,
                schema,
                payload,
            } => {
                let handle = ensure_mounted(shell, runtime, &key, std::slice::from_ref(&schema))?;
                emit_fact(runtime, &handle, schema_name(schema.as_str())?, payload)?;
            }
            // The public core API exposes no unmount, so a removed thing keeps its path and its
            // last retained fact; it simply stops receiving new ones.
            ThingDelta::Remove { .. } => {}
        }
    }
    Ok(())
}

/// Mounts a thing under the owned prefix, or returns the handle already mounted there.
fn ensure_mounted(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    key: &ThingKey,
    schemas: &[SchemaTag],
) -> SdkResult<wrath_adapter_sdk::ThingHandle> {
    let path = format!("{}/{}", shell.config.owned_prefix, key.as_str());
    if let Some(handle) = runtime.thing(&path) {
        return Ok(handle);
    }
    let emitted = schemas
        .iter()
        .map(|tag| schema_name(tag.as_str()))
        .collect::<SdkResult<Vec<SchemaName>>>()?;
    runtime.mount_thing(path, emitted, shell.accepted.clone())
}

/// Emits one fact, always stamped as external untrusted data.
fn emit_fact(
    runtime: &AdapterRuntime<Arc<Shell>>,
    handle: &wrath_adapter_sdk::ThingHandle,
    schema: SchemaName,
    payload: Value,
) -> SdkResult<()> {
    let event = Event::fact(
        handle.id(),
        handle.path().clone(),
        schema,
        payload,
        runtime.principal().clone(),
        Origin::ExternalUntrusted,
    );
    runtime.ctx().emit(event)?;
    Ok(())
}

/// The SDK startup hook waits for the first poll and each initial subscription attempt.
/// Keep servicing callbacks and lease deadlines while those requests are in flight.
async fn run_owner(
    rx: &mut mpsc::Receiver<Message>,
    subscriptions: &mut Subscriptions,
) -> SdkResult<()> {
    let Some(Message::Start(runtime, listener, ready)) = rx.recv().await else {
        return Err(stopped());
    };
    let shell = Arc::clone(runtime.state());
    let mut owner = Owner {
        runtime,
        state: Arc::default(),
        fence: StateFence::new(),
    };
    let app = Router::new()
        .route(CALLBACK_PATH, any(handle_notify))
        .layer(DefaultBodyLimit::max(MAX_NOTIFY_BYTES))
        .with_state(Arc::clone(&shell));
    subscriptions.start(&shell, listener.local_addr()?.port());
    let server = async { axum::serve(listener, app).await };
    tokio::pin!(server);

    let mut ready = Some(ready);
    let mut polls = JoinSet::new();
    let mut ticker = tokio::time::interval(shell.config.poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            result = &mut server => return result.map_err(SdkError::Io),
            Some(message) = rx.recv() => owner.handle(message, subscriptions),
            _ = ticker.tick(), if polls.is_empty() => {
                let stamp = owner.fence.read_started();
                let shell = Arc::clone(&shell);
                polls.spawn(async move { (stamp, poll_round(shell).await) });
            }
            Some(result) = polls.join_next() => {
                let (stamp, poll) = result.map_err(|err| SdkError::Protocol(err.to_string()))?;
                owner.finish_poll(stamp, poll)?;
            }
            count = subscriptions.update(&shell) => {
                let count = count?;
                if owner.state.subscriptions != count {
                    owner.fold([SonosInput::SubscriptionCount { count }])?;
                }
            }
        }
        if owner.state.last_poll_ok.is_some() && subscriptions.initialized() {
            if let Some(ready) = ready.take() {
                let _ = ready.send(());
            }
        }
    }
}

/// Handles one GENA `NOTIFY`.
async fn handle_notify(
    State(shell): State<Arc<Shell>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if method.as_str() != "NOTIFY" {
        return StatusCode::METHOD_NOT_ALLOWED;
    }
    if body.len() > MAX_NOTIFY_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE;
    }

    let pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();

    let Ok(notify) = gena::parse_notify_headers(&pairs) else {
        return StatusCode::BAD_REQUEST;
    };
    let Ok(change) = gena::decode_notify(&body) else {
        return StatusCode::BAD_REQUEST;
    };
    shell
        .request(|tx| Message::Notify(notify, change, tx))
        .await
        .unwrap_or(StatusCode::SERVICE_UNAVAILABLE)
}

/// Whether event number `seq` is older than `last`, the newest one folded in for its
/// subscription.
///
/// A speaker numbers a subscription's events from 0 and wraps from `u32::MAX` to 1, so `seq` is
/// older when it is behind `last` by less than half the number space.
fn gena_seq_is_older(seq: u32, last: u32) -> bool {
    let behind = last.wrapping_sub(seq);
    behind != 0 && behind < u32::MAX / 2
}

/// Strips the owned prefix from a bus path and validates the remainder as a thing key.
fn relative_key(path: &str, owned_prefix: &str) -> SdkResult<ThingKey> {
    let trimmed = path.trim_start_matches('/');
    let prefix = owned_prefix.trim_matches('/');
    let rest = trimmed
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or_else(|| SdkError::handler("unknown_thing", "path is outside this adapter"))?;
    ThingKey::new(rest).map_err(algebra)
}

/// Parses a schema tag into a core schema name.
fn schema_name(tag: &str) -> SdkResult<SchemaName> {
    SchemaName::parse(tag).map_err(SdkError::Core)
}

/// Maps a pure-algebra error onto the SDK error a handler reports.
fn algebra(err: AlgebraError) -> SdkError {
    match err {
        AlgebraError::UnknownThing { .. } => SdkError::handler("unknown_thing", err.to_string()),
        AlgebraError::UnsupportedCommand { .. } => {
            SdkError::handler("unsupported_command", err.to_string())
        }
        AlgebraError::InvalidKey { .. } | AlgebraError::InvalidSchemaTag { .. } => {
            SdkError::handler("invalid_key", err.to_string())
        }
        other => SdkError::Protocol(other.to_string()),
    }
}

/// Wraps an IPv6 literal in brackets so it can appear in a URL authority.
fn endpoint_host_literal(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// The validated location of one event endpoint, for a caller that wants to check it.
#[must_use]
pub fn event_location(speaker: &SpeakerEndpoint, service: SoapService) -> Option<SpeakerLocation> {
    endpoint::parse_location(&format!(
        "http://{}:{}{}",
        endpoint_host_literal(&speaker.host),
        speaker.port,
        service.event_path()
    ))
    .ok()
}

/// The zone groups a caller already knows about, for diagnostics.
#[must_use]
pub fn known_groups(state: &SonosState) -> Vec<ZoneGroup> {
    state.groups.values().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn speaker() -> SpeakerEndpoint {
        SpeakerEndpoint::new("RINCON_A", "192.168.1.10")
    }

    #[test]
    fn schema_descriptors_carry_the_documented_flags() {
        let player = media_player_schema().expect("descriptor");
        assert!(player.retained);
        assert_eq!(player.safety, SafetyClass::Standard);

        let announce = announce_schema().expect("descriptor");
        assert!(announce.retained);
        assert_eq!(
            announce.safety,
            SafetyClass::Critical,
            "an announcement interrupts playback and can sound like a doorbell"
        );

        let group = group_schema().expect("descriptor");
        assert!(group.retained);
        assert_eq!(group.safety, SafetyClass::Standard);

        let control = control_schema().expect("descriptor");
        assert!(!control.retained, "a command schema is not retained");
        assert_eq!(control.safety, SafetyClass::Standard);

        let status = status_schema().expect("descriptor");
        assert!(status.retained);
        assert_eq!(status.safety, SafetyClass::Standard);

        let descriptors = sonos_schemas().expect("descriptors");
        assert_eq!(descriptors.len(), 6);
        assert!(descriptors.contains(&names::name_schema()));
    }

    #[test]
    fn a_default_configuration_validates() {
        let config = SonosConfig::new([speaker()]).expect("valid");
        assert_eq!(config.name, DEFAULT_NAME);
        assert_eq!(config.owned_prefix, DEFAULT_OWNED_PREFIX);
        assert!(!config.subscribe_events);
        assert_eq!(config.poll_interval, DEFAULT_POLL_INTERVAL);
        assert_eq!(config.egress_cidrs, DEFAULT_DEVICE_CIDRS);
        assert_eq!(config.callback_url(1401), "http://127.0.0.1:1401/gena");
        assert_eq!(
            config
                .with_poll_interval(Duration::from_millis(10))
                .poll_interval,
            MIN_POLL_INTERVAL
        );
    }

    #[test]
    fn a_configuration_refuses_unsafe_speakers_and_hosts() {
        assert!(SonosConfig::new(Vec::new()).is_err(), "no speakers");

        let public = SonosConfig::new([SpeakerEndpoint::new("RINCON_A", "8.8.8.8")]);
        assert!(public.is_err(), "a public host is refused");

        let metadata = SonosConfig::new([SpeakerEndpoint::new("RINCON_A", "169.254.169.254")]);
        assert!(metadata.is_err(), "a metadata address is refused");

        let traversal = SonosConfig::new([SpeakerEndpoint::new("../etc", "192.168.1.10")]);
        assert!(traversal.is_err(), "an unsafe identifier is refused");

        let zero_port = SonosConfig::new([speaker().with_port(0)]);
        assert!(zero_port.is_err(), "port 0 is refused");

        let bad_callback = SonosConfig::new([speaker()])
            .expect("valid")
            .with_callback(SocketAddr::from(([0, 0, 0, 0], 0)), "8.8.8.8");
        assert!(bad_callback.validate().is_err());

        let no_egress = SonosConfig::new([speaker()])
            .expect("valid")
            .with_egress_cidrs(Vec::<String>::new());
        assert!(no_egress.validate().is_err());

        let bad_prefix = SonosConfig::new([speaker()])
            .expect("valid")
            .with_owned_prefix("sonos");
        assert!(bad_prefix.validate().is_err());
    }

    #[test]
    fn bus_paths_are_reduced_to_relative_thing_keys() {
        assert_eq!(
            relative_key("/sonos/speakers/RINCON_A", "/sonos")
                .expect("key")
                .as_str(),
            "speakers/RINCON_A"
        );
        assert!(relative_key("/other/speakers/RINCON_A", "/sonos").is_err());
        assert!(relative_key("/sonos", "/sonos").is_err());
        assert!(relative_key("/sonos/speakers/../etc", "/sonos").is_err());
    }

    #[test]
    fn endpoint_urls_are_built_from_validated_parts() {
        let speaker = speaker();
        assert_eq!(
            speaker
                .control_url(SoapService::AvTransport.control_path())
                .expect("url"),
            "http://192.168.1.10:1400/MediaRenderer/AVTransport/Control"
        );
        let hostile = SpeakerEndpoint::new("RINCON_A", "8.8.8.8");
        assert!(hostile.control_url("/x").is_err());
        assert!(speaker.control_url("/x?y=1").is_err());

        let location = event_location(&speaker, SoapService::ZoneGroupTopology).expect("location");
        assert_eq!(location.path, "/ZoneGroupTopology/Event");
        assert_eq!(location.port, 1400);
    }

    #[test]
    fn ipv6_hosts_are_bracketed_in_callback_urls() {
        let config = SonosConfig::new([SpeakerEndpoint::new("RINCON_A", "::1")])
            .expect("valid")
            .with_callback(SocketAddr::from(([0, 0, 0, 0], 0)), "::1");
        assert_eq!(config.callback_url(1401), "http://[::1]:1401/gena");
    }

    #[test]
    fn an_event_number_is_older_only_when_it_is_behind_the_newest() {
        assert!(gena_seq_is_older(1, 2));
        assert!(!gena_seq_is_older(2, 2), "a repeated event is not older");
        assert!(!gena_seq_is_older(3, 2));
        assert!(!gena_seq_is_older(1, u32::MAX), "the number wraps to 1");
        assert!(gena_seq_is_older(u32::MAX - 1, u32::MAX));
    }

    #[test]
    fn building_an_adapter_needs_no_runtime() {
        let config = SonosConfig::new([speaker()]).expect("valid");
        let adapter = build_sonos_adapter(config).expect("adapter builds");
        let manifest = adapter.manifest();
        assert_eq!(manifest.name, DEFAULT_NAME);
        assert_eq!(manifest.owned_prefix.as_str(), DEFAULT_OWNED_PREFIX);
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|name| name.as_str() == "media.announce@1"));
        assert!(manifest
            .schemas_accepted
            .iter()
            .any(|name| name.as_str() == "sonos.control@1"));
        assert!(adapter.callback_addr().is_none(), "nothing is bound yet");
        assert_eq!(adapter.config().speakers.len(), 1);
    }

    #[test]
    fn an_invalid_configuration_never_builds_an_adapter() {
        let config = SonosConfig::new([SpeakerEndpoint::new("RINCON_A", "8.8.8.8")]);
        assert!(config.is_err());
        let mut broken = SonosConfig::new([speaker()]).expect("valid");
        broken.speakers[0].host = "8.8.8.8".to_owned();
        assert!(build_sonos_adapter(broken).is_err());
    }
}
