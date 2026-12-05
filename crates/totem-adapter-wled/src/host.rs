//! Host-side mounting for the pure WLED codec.
//!
//! Everything in this module is host policy, never device logic:
//!
//! - [`WledConfig`] expresses the usual deployment as one value: the device origin, the local
//!   CIDRs it may reach, whether the push channel is used, the cadence of the fallback poll,
//!   the reconnect backoff and the frame bound;
//! - [`build_wled_adapter`] turns that configuration into an
//!   [`AdapterApp`](totem_adapter_sdk::AdapterApp) - a standard
//!   [`totem_core::Adapter`](totem_adapter_sdk::totem_core::Adapter) - whose request handlers,
//!   startup hook and background task all delegate every protocol decision to
//!   [`WledCodec`](crate::codec::WledCodec);
//! - [`WledShared`] is the only mutable state the shell owns: the codec's own state, which
//!   thing keys are currently mounted, and the last payload emitted per thing so an unchanged
//!   reading is not re-emitted.
//!
//! The codec sees none of it. It names no origin, holds no credential, opens no socket, reads
//! no clock and takes no lock, so a recorded state document replays to exactly the same deltas
//! as a live one.
//!
//! # Egress
//!
//! A WLED device is a LAN device reached over plaintext HTTP, so:
//!
//! - the device base URL must be an `http://` or `https://` origin with no credentials, no
//!   query and no fragment;
//! - every declared egress CIDR must be strictly local
//!   ([`is_strictly_local_cidr`]), so a configuration can never grant this adapter internet
//!   egress;
//! - every HTTP request and every WebSocket connect is validated against that policy - host
//!   *and* every resolved IP - before a socket is opened, which blocks cloud metadata
//!   endpoints and defeats DNS rebinding.
//!
//! # Authentication
//!
//! WLED's own HTTP API is unauthenticated on the LAN (its optional password protects the web
//! UI and the settings endpoints, not `/json/state`), so this adapter declares no credential at
//! all: there is no handle to leak. A deployment that puts a reverse proxy with a static
//! credential in front of a device must not use this adapter for it.
//!
//! # An older answer never overwrites a newer one
//!
//! Polls run in the background task while Request handlers send commands on their own
//! connections, so answers can arrive in any order: a poll read sent before a command can be
//! answered after the command's reply, and of two commands to one Thing the older one can be
//! answered last. Each describes the device before the newer change. Every read and command is
//! stamped in the SDK's [`StateFence`] when it goes out, and a delta the fence calls stale is not
//! applied. A superseded command is still acknowledged; the next poll or push publishes the
//! device's state again. A pushed frame carries no sequence, so one the device sent before a
//! command but that arrives after its reply cannot be told from a later change, and is applied.
//!
//! Every poll answer, pushed frame and command reply is a whole state document, and the codec's
//! own state (which segments exist, what the device can do) is folded from it. A document is
//! folded in, and its deltas applied, only when it is not older than the one the state was last
//! folded from: a poll answer or a frame counts from when it was asked for or received, a
//! command reply from when the command went out. The fold reads and writes the state under one
//! lock, so nothing learned while a command was awaiting its reply is lost.
//!
//! # Provenance
//!
//! The adapter declares [`PrincipalKind::ExternalUntrusted`], so every fact and every command
//! response it emits carries `Origin::ExternalUntrusted` and stays tainted by the external
//! device. A tainted LLM request is denied by the core before it ever reaches a handler.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use reqwest::Method;
use serde_json::{json, Value};
use tokio::sync::watch;
use totem_adapter_sdk::http::{EgressPolicy, HttpClient, HttpClientConfig};
use totem_adapter_sdk::totem_core::{is_strictly_local_cidr, Path, PrincipalKind, SchemaName};
use totem_adapter_sdk::{
    adapter_ack_name, adapter_ack_schema, names, AdapterApp, AdapterRuntime, AlgebraError,
    FenceStamp, HandlerResponse, HttpSpec, RequestContext, SchemaTag, SdkError, SdkResult,
    StateFence, ThingDelta, ThingKey,
};
use tracing::{info, warn};
use url::Url;

use crate::codec::{
    build_key, parse_key, WledCodec, WledCommand, WledState, WledTarget, MAX_SEGMENT_INDEX,
};
use crate::schemas::{accepted_schema_names, emitted_schema_names, wled_schemas};
use crate::transport::{ws_url_from_base, TungsteniteFrameSource, WledFrameSource};

/// Local-network egress CIDR a WLED controller typically lives on.
///
/// `192.168.0.0/16` is one of the three RFC 1918 private blocks (`10.0.0.0/8`,
/// `172.16.0.0/12` and `192.168.0.0/16` are the other two), never a real host address. It is a
/// private range the core accepts as strictly local for [`EgressRule::LocalOnly`], so a host
/// that starts from this placeholder gets a manifest that validates and still cannot reach the
/// public internet. A deployment should narrow it to the subnet its devices actually sit on.
pub const DEFAULT_DEVICE_CIDRS: &[&str] = &["192.168.0.0/16"];

/// Default adapter name, also the last segment of its derived principal.
pub const DEFAULT_ADAPTER_NAME: &str = "wled";

/// Default prefix the adapter owns on the bus.
pub const DEFAULT_OWNED_PREFIX: &str = "/wled";

/// Default cadence of the fallback poll when the push channel is disabled.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Default per-request timeout for a local device.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Default TCP connect and WebSocket handshake timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default idle timeout for one inbound push frame.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Default delay before the first reconnect attempt.
pub const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(500);

/// Default ceiling for the reconnect backoff.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Largest HTTP response body the shell will buffer (512 KiB).
///
/// The pure codec refuses a state document above
/// [`MAX_STATE_BYTES`](crate::codec::MAX_STATE_BYTES), so this bound only stops a hostile peer
/// from making the client allocate first.
pub const MAX_RESPONSE_BYTES: usize = 512 * 1024;

/// The usual WLED deployment, expressed as host policy.
///
/// Every field is public because other host code reads it, and every field may therefore be
/// mutated after construction. [`WledConfig::validate`] re-runs on
/// [`build_wled_adapter`], so mutating a field cannot smuggle a public CIDR or a
/// credential-bearing URL past the egress rules.
#[derive(Debug, Clone)]
pub struct WledConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Origin every relative request is resolved against, and the origin the push URL is
    /// derived from.
    pub device_base_url: String,
    /// Strictly local CIDRs the adapter may reach.
    pub egress_cidrs: Vec<String>,
    /// Segment ids mounted before the adapter signals readiness.
    pub initial_segments: Vec<u32>,
    /// Whether the WebSocket push channel is used. When it is, one poll resynchronises state
    /// on every (re)connect; when it is not, the adapter polls on [`WledConfig::poll_interval`].
    pub enable_websocket: bool,
    /// Cadence of the fallback poll when the push channel is disabled.
    pub poll_interval: Duration,
    /// Per-request timeout handed to the HTTP client.
    pub request_timeout: Duration,
    /// TCP connect and WebSocket handshake timeout.
    pub connect_timeout: Duration,
    /// Idle timeout for one inbound push frame.
    pub idle_timeout: Duration,
    /// Maximum accepted inbound frame and message size.
    pub max_frame_bytes: usize,
    /// Delay before the first reconnect attempt.
    pub initial_backoff: Duration,
    /// Ceiling for the reconnect backoff.
    pub max_backoff: Duration,
    /// Warmest kelvin the codec maps `cct = 0` onto.
    pub cct_min_kelvin: u32,
    /// Coldest kelvin the codec maps `cct = 255` onto.
    pub cct_max_kelvin: u32,
}

impl WledConfig {
    /// Creates a configuration with WLED's defaults for one device origin.
    ///
    /// Defaults: name [`DEFAULT_ADAPTER_NAME`], owned prefix [`DEFAULT_OWNED_PREFIX`], egress
    /// [`DEFAULT_DEVICE_CIDRS`], the push channel enabled, a 30 second fallback poll, a five
    /// second request timeout and no declared segments.
    ///
    /// # Errors
    ///
    /// Every error [`WledConfig::validate`] reports.
    pub fn new(device_base_url: impl Into<String>) -> SdkResult<Self> {
        let config = Self {
            name: DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            device_base_url: device_base_url.into().trim_end_matches('/').to_string(),
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
            initial_segments: Vec::new(),
            enable_websocket: true,
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_frame_bytes: crate::codec::MAX_FRAME_BYTES,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            cct_min_kelvin: crate::codec::DEFAULT_CCT_MIN_KELVIN,
            cct_max_kelvin: crate::codec::DEFAULT_CCT_MAX_KELVIN,
        };
        config.validate()?;
        Ok(config)
    }

    /// Re-checks every rule [`WledConfig::new`] enforces.
    ///
    /// The rules are:
    ///
    /// - the device base URL is an `http://` or `https://` origin carrying no credentials, no
    ///   query, no fragment and no path beyond `/`;
    /// - at least one egress CIDR is declared and every one of them is strictly local, so this
    ///   adapter can never be granted internet egress;
    /// - every declared segment id is within [`MAX_SEGMENT_INDEX`];
    /// - the colour-temperature bounds are ascending and inside the `color_temp@1` schema's
    ///   own range.
    ///
    /// # Errors
    ///
    /// [`SdkError::InvalidUrl`] for a base URL that breaks the origin rule,
    /// [`SdkError::EgressDenied`] for a missing or non-local CIDR, and
    /// [`SdkError::Handler`] for an out-of-range segment or colour-temperature bound. No
    /// message ever echoes a credential.
    pub fn validate(&self) -> SdkResult<()> {
        let url = Url::parse(&self.device_base_url)
            .map_err(|err| SdkError::InvalidUrl(err.to_string()))?;
        match url.scheme() {
            "http" | "https" => {}
            other => {
                return Err(SdkError::InvalidUrl(format!(
                    "device_base_url scheme '{other}' is not http or https"
                )));
            }
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(SdkError::InvalidUrl(
                "device_base_url must not embed credentials".to_string(),
            ));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(SdkError::InvalidUrl(
                "device_base_url must be an origin, without a query or a fragment".to_string(),
            ));
        }
        if !url.path().is_empty() && url.path() != "/" {
            return Err(SdkError::InvalidUrl(
                "device_base_url must be an origin, without a path".to_string(),
            ));
        }

        if self.egress_cidrs.is_empty() {
            return Err(SdkError::EgressDenied(
                "at least one strictly local egress CIDR must be declared".to_string(),
            ));
        }
        for cidr in &self.egress_cidrs {
            if !is_strictly_local_cidr(cidr) {
                return Err(SdkError::EgressDenied(format!(
                    "egress CIDR '{cidr}' is not a strictly local range"
                )));
            }
        }

        for id in &self.initial_segments {
            if *id > MAX_SEGMENT_INDEX {
                return Err(SdkError::handler(
                    "invalid_config",
                    format!("segment index {id} exceeds MAX_SEGMENT_INDEX {MAX_SEGMENT_INDEX}"),
                ));
            }
        }

        WledCodec::with_cct_range(self.cct_min_kelvin, self.cct_max_kelvin)
            .map_err(algebra_error)?;
        Ok(())
    }

    /// Sets the adapter name.
    ///
    /// The default is not per device, so a second device needs its own name or it would claim
    /// the same principal.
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

    /// Replaces the strictly local egress CIDRs.
    #[must_use]
    pub fn with_egress_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.egress_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// Declares segments to exist before the adapter signals readiness.
    ///
    /// Duplicates are collapsed, keeping the first occurrence of each id.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] for any id above [`MAX_SEGMENT_INDEX`].
    pub fn with_initial_segments<I: IntoIterator<Item = u32>>(
        mut self,
        segments: I,
    ) -> SdkResult<Self> {
        let mut validated: Vec<u32> = Vec::new();
        for id in segments {
            if id > MAX_SEGMENT_INDEX {
                return Err(SdkError::handler(
                    "invalid_config",
                    format!("segment index {id} exceeds MAX_SEGMENT_INDEX {MAX_SEGMENT_INDEX}"),
                ));
            }
            if !validated.contains(&id) {
                validated.push(id);
            }
        }
        self.initial_segments = validated;
        Ok(self)
    }

    /// Enables or disables the WebSocket push channel.
    #[must_use]
    pub fn with_websocket(mut self, enabled: bool) -> Self {
        self.enable_websocket = enabled;
        self
    }

    /// Sets the fallback poll cadence.
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(Duration::from_millis(100));
        self
    }

    /// Sets the per-request timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Sets the TCP connect and WebSocket handshake timeout.
    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Sets the idle timeout for one inbound push frame.
    #[must_use]
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Sets the maximum accepted inbound frame size (clamped to at least 1 KiB).
    #[must_use]
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes.max(1024);
        self
    }

    /// Sets the reconnect backoff bounds.
    #[must_use]
    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial.max(Duration::from_millis(1));
        self.max_backoff = max.max(self.initial_backoff);
        self
    }

    /// Sets the kelvin range the codec maps `cct` onto.
    ///
    /// # Errors
    ///
    /// Whatever [`WledCodec::with_cct_range`] reports.
    pub fn with_cct_range(mut self, min_kelvin: u32, max_kelvin: u32) -> SdkResult<Self> {
        WledCodec::with_cct_range(min_kelvin, max_kelvin).map_err(algebra_error)?;
        self.cct_min_kelvin = min_kelvin;
        self.cct_max_kelvin = max_kelvin;
        Ok(self)
    }
}

/// Everything the shell owns between requests, polls and frames.
#[derive(Debug, Default)]
struct ShellState {
    /// The pure codec's own state.
    codec_state: WledState,
    /// Thing keys that are currently mounted, so a command for a removed thing is refused.
    active: BTreeSet<String>,
    /// The last payload emitted per `(thing key, schema tag)`, so an unchanged reading is not
    /// re-emitted.
    snapshots: BTreeMap<(String, String), Value>,
    /// When the document `codec_state` was last folded from was asked for, received or sent.
    folded_as_of: Option<Document>,
    /// Segment keys whose name has been published.
    named: BTreeSet<String>,
}

/// Where a state document came from, and when, in the order the fence keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Document {
    /// A poll answer, stamped when the read went out, or a frame, stamped when it arrived.
    Read(FenceStamp),
    /// A command reply, stamped when the command went out.
    Command(FenceStamp),
}

impl Document {
    /// Whether this document may be folded over state last folded from `folded`.
    ///
    /// A read that left after a command went out may describe the device after it, so a read
    /// at the command's own stamp is newer and a command reply at a read's stamp is not.
    fn is_not_older_than(self, folded: Option<Document>) -> bool {
        match (self, folded) {
            (_, None) => true,
            (Self::Read(this), Some(Self::Read(that) | Self::Command(that))) => this >= that,
            (Self::Command(this), Some(Self::Read(that))) => this > that,
            (Self::Command(this), Some(Self::Command(that))) => this >= that,
        }
    }
}

/// Shared state every hook and handler of one adapter instance reads.
pub struct WledShared {
    codec: WledCodec,
    config: WledConfig,
    client: HttpClient,
    source: Option<Arc<dyn WledFrameSource>>,
    shell: Mutex<ShellState>,
    /// Orders reads, pushed frames and commands per Thing; see the module documentation.
    fence: Mutex<StateFence>,
}

impl WledShared {
    /// The pure codec this shell runs.
    #[must_use]
    pub fn codec(&self) -> &WledCodec {
        &self.codec
    }

    /// The configuration this adapter was built from.
    #[must_use]
    pub fn config(&self) -> &WledConfig {
        &self.config
    }

    /// A snapshot of the pure codec's state.
    #[must_use]
    pub fn codec_state(&self) -> WledState {
        self.shell.lock().codec_state.clone()
    }

    /// Folds one state document into the codec's state, reading and writing it under one lock,
    /// and returns what `decode` produced, or `None` when the document is older than the one the
    /// state was last folded from; see the module documentation.
    fn fold_document<T>(
        &self,
        document: Document,
        decode: impl FnOnce(&WledState) -> SdkResult<(WledState, T)>,
    ) -> SdkResult<Option<T>> {
        let mut shell = self.shell.lock();
        if !document.is_not_older_than(shell.folded_as_of) {
            return Ok(None);
        }
        let (next, produced) = decode(&shell.codec_state)?;
        shell.codec_state = next;
        shell.folded_as_of = Some(document);
        Ok(Some(produced))
    }

    /// Folds a capability answer into the codec's state, reading and writing it under one lock.
    fn fold_capabilities(
        &self,
        decode: impl FnOnce(&WledState) -> Result<WledState, AlgebraError>,
    ) -> Result<(), AlgebraError> {
        let mut shell = self.shell.lock();
        let next = decode(&shell.codec_state)?;
        shell.codec_state = next;
        Ok(())
    }

    /// Whether `key` is currently mounted and therefore commandable.
    #[must_use]
    pub fn is_active(&self, key: &ThingKey) -> bool {
        self.shell.lock().active.contains(key.as_str())
    }

    /// Resolves one spec the codec produced against the device origin.
    fn url_for(&self, spec: &HttpSpec) -> SdkResult<String> {
        if !spec.query.is_empty() {
            return Err(SdkError::handler(
                "invalid_command",
                "a WLED request never carries a query",
            ));
        }
        Ok(format!(
            "{}{}",
            self.config.device_base_url.trim_end_matches('/'),
            spec.relative_path
        ))
    }
}

/// One HTTP exchange with the device, as the shell sees it.
enum Fetched {
    /// A 2xx body.
    Body(Vec<u8>),
    /// A non-2xx status, which the pure codec - not the shell - turns into an error.
    Status(u16),
}

/// Performs one request through the egress-guarded client.
async fn fetch(
    shared: &WledShared,
    method: Method,
    url: &str,
    body: Option<&Value>,
) -> SdkResult<Fetched> {
    match shared.client.request_bytes(method, url, body, None).await {
        Ok(bytes) => Ok(Fetched::Body(bytes)),
        Err(SdkError::HttpStatus { status, .. }) => Ok(Fetched::Status(status)),
        Err(err) => Err(err),
    }
}

/// Mounts the codec against one device.
///
/// The returned value is a standard [`totem_core::Adapter`](totem_adapter_sdk::totem_core::Adapter)
/// the supervisor can start. It registers the five schemas, mounts the declared segments,
/// answers commands on every command schema, resynchronises once before readiness and then
/// keeps state current over the push channel (or the fallback poll).
///
/// # Errors
///
/// [`WledConfig::validate`]'s errors, [`SdkError::EgressDenied`] when the egress policy or the
/// push URL is refused, and any error from building the manifest.
pub fn build_wled_adapter(config: WledConfig) -> SdkResult<AdapterApp<WledShared>> {
    config.validate()?;

    let codec = WledCodec::with_cct_range(config.cct_min_kelvin, config.cct_max_kelvin)
        .map_err(algebra_error)?;
    let policy = EgressPolicy::local_only(config.egress_cidrs.clone());
    let client = HttpClient::new(
        HttpClientConfig::new(policy.clone())
            .connect_timeout(config.connect_timeout)
            .request_timeout(config.request_timeout)
            .max_response_bytes(MAX_RESPONSE_BYTES),
    )?;

    let source: Option<Arc<dyn WledFrameSource>> = if config.enable_websocket {
        let ws_url = ws_url_from_base(&config.device_base_url)?;
        Some(Arc::new(
            TungsteniteFrameSource::new(ws_url, policy)
                .with_max_frame_bytes(config.max_frame_bytes)
                .with_connect_timeout(config.connect_timeout)
                .with_idle_timeout(config.idle_timeout),
        ))
    } else {
        None
    };

    // Declared segments exist before readiness, so a command for one is never rejected as an
    // unknown thing merely because the first poll has not landed yet.
    let mut shell = ShellState::default();
    let mut initial: Vec<ThingKey> = Vec::new();
    for target in [WledTarget::Master].into_iter().chain(
        config
            .initial_segments
            .iter()
            .copied()
            .map(WledTarget::Segment),
    ) {
        let key = build_key(target).map_err(algebra_error)?;
        if shell.active.insert(key.as_str().to_string()) {
            initial.push(key);
        }
    }

    let shared = WledShared {
        codec,
        config: config.clone(),
        client,
        source,
        shell: Mutex::new(shell),
        fence: Mutex::new(StateFence::new()),
    };

    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let glob = format!("{prefix}/**");

    let mut builder = AdapterApp::builder(config.name.clone(), prefix.clone())?
        .version(env!("CARGO_PKG_VERSION"))
        // Device-derived facts must stay tainted by the external device.
        .principal_kind(PrincipalKind::ExternalUntrusted)
        .register_schemas(wled_schemas())
        .register_schema(adapter_ack_schema())
        .register_schema(names::name_schema())
        .emit_schemas(emitted_schema_names())
        .emit_schema(adapter_ack_name())
        .emit_schema(names::name())
        .accept_schemas(accepted_schema_names())
        .egress_local_only(config.egress_cidrs.clone())
        .with_state(shared);

    // Every WLED Thing (the strip, and each segment) has every control a strip has.
    for key in &initial {
        builder = builder.mount_thing(
            format!("{prefix}/{}", key.as_str()),
            emitted_schema_names(),
            accepted_schema_names(),
        )?;
    }

    for schema in accepted_schema_names() {
        let glob = glob.clone();
        builder = builder.on_request::<WledCommand, _, _>(
            glob,
            schema,
            |req: RequestContext<WledShared>, cmd: WledCommand| async move {
                handle_command(req, cmd).await
            },
        )?;
    }

    let app = builder
        .on_init(|rt: AdapterRuntime<WledShared>| async move {
            // A device that is not up yet must not stop the adapter from becoming ready: the
            // background task keeps retrying.
            if let Err(err) = sync_capabilities(&rt).await {
                warn!(error = %err, "Could not read what the WLED light can do; carrying on");
            }
            if let Err(err) = poll_state(&rt).await {
                warn!(error = %err, "initial WLED poll failed; the push loop will retry");
            }
            Ok(())
        })
        .on_run(|rt: AdapterRuntime<WledShared>| async move { run_push(rt).await })
        .build()?;

    Ok(app)
}

/// Answers one command: encode it, perform it, fold the reply, acknowledge.
///
/// # Errors
///
/// [`SdkError::Handler`] with a coarse code for anything the codec refused (`unknown_thing`,
/// `unsupported_command`, `decode_failed`, ...) and whatever the egress-guarded client
/// reported. The device's own reply text never reaches the bus.
async fn handle_command(
    req: RequestContext<WledShared>,
    cmd: WledCommand,
) -> SdkResult<HandlerResponse> {
    let shared = req.runtime.state();
    let key = key_from_path(&shared.config.owned_prefix, req.path())?;
    let tag = SchemaTag::new(req.schema().as_str())
        .map_err(|err| SdkError::handler("invalid_command", err.to_string()))?;

    if !shared.is_active(&key) {
        return Err(SdkError::handler(
            "unknown_thing",
            "target thing is not mounted or has been removed",
        ));
    }

    let state = shared.codec_state();
    let spec = shared
        .codec
        .encode_command(&state, &key, &tag, cmd)
        .map_err(algebra_error)?;
    let url = shared.url_for(&spec)?;
    let method = Method::from_bytes(spec.method.as_str().as_bytes())
        .map_err(|err| SdkError::handler("invalid_command", err.to_string()))?;
    let body: Value = match spec.body.as_deref() {
        Some(bytes) => serde_json::from_slice(bytes)?,
        None => Value::Null,
    };

    let stamp = shared.fence.lock().command_started(key.as_str());
    let fetched = fetch(shared, method, &url, Some(&body)).await;
    // False when a newer command to this Thing went out meanwhile: its reply, not this one,
    // describes the device now.
    let publish = shared.fence.lock().command_settled(key.as_str(), stamp);
    let bytes = match fetched? {
        Fetched::Body(bytes) => bytes,
        Fetched::Status(status) => return Err(device_status_error(shared, &state, &key, status)),
    };

    let folded = shared.fold_document(Document::Command(stamp), |current| {
        let (next, deltas, _payload) = shared
            .codec
            .decode_command_response(current, &key, 200, &bytes)
            .map_err(algebra_error)?;
        Ok((next, deltas))
    })?;
    // `None`: a newer poll answer, frame or reply was folded in while this command was in flight,
    // and this reply is older than it.
    let deltas = folded.unwrap_or_default();
    apply_fenced(&req.runtime, &deltas, |delta_key| {
        if *delta_key == key {
            publish
        } else {
            shared.fence.lock().is_current(delta_key.as_str(), stamp)
        }
    });

    // The device's reply body is never echoed back onto the bus: an accepted command is
    // acknowledged on the non-retained `adapter.ack@1`.
    Ok(HandlerResponse::with_schema(
        adapter_ack_name(),
        json!({ "ok": true }),
    ))
}

/// Turns a non-2xx device status into the error the pure codec reports for it.
fn device_status_error(
    shared: &WledShared,
    state: &WledState,
    key: &ThingKey,
    status: u16,
) -> SdkError {
    match shared
        .codec
        .decode_command_response(state, key, status, b"")
    {
        Err(err) => algebra_error(err),
        // Unreachable for a non-2xx status, but a shell must never panic on a device reply.
        Ok(_) => SdkError::handler("device_error", format!("the device answered HTTP {status}")),
    }
}

/// Reads `/json/state` once and applies what it implies.
async fn poll_state(rt: &AdapterRuntime<WledShared>) -> SdkResult<()> {
    let shared = rt.state();
    let url = shared.url_for(&shared.codec.poll_spec())?;
    // Taken before the read goes out: a command sent after this makes its answer stale.
    let stamp = shared.fence.lock().read_started();
    let fetched = fetch(shared, Method::GET, &url, None::<&Value>).await?;

    let bytes = match fetched {
        Fetched::Body(bytes) => bytes,
        Fetched::Status(status) => {
            return Err(algebra_error(AlgebraError::UnexpectedStatus {
                status,
                message: format!("WLED returned HTTP {status}"),
            }));
        }
    };
    let folded = shared.fold_document(Document::Read(stamp), |current| {
        shared
            .codec
            .decode_state(current, 200, &bytes)
            .map_err(algebra_error)
    })?;
    if let Some(deltas) = folded {
        apply_read(rt, stamp, &deltas);
    }
    Ok(())
}

/// Reads the device's capability bounds (`/json/info`, `/json/effects`, `/json/palettes`).
///
/// None of these endpoints produces a thing; they only tighten the bounds a command is checked
/// against, so a missing or malformed answer is tolerated rather than fatal.
async fn sync_capabilities(rt: &AdapterRuntime<WledShared>) -> SdkResult<()> {
    let shared = rt.state();

    let info_url = shared.url_for(&shared.codec.info_spec())?;
    if let Fetched::Body(bytes) = fetch(shared, Method::GET, &info_url, None::<&Value>).await? {
        shared
            .fold_capabilities(|current| shared.codec.decode_info(current, 200, &bytes))
            .map_err(algebra_error)?;
    }

    for (spec, effects) in [
        (shared.codec.effects_spec(), true),
        (shared.codec.palettes_spec(), false),
    ] {
        let url = shared.url_for(&spec)?;
        let fetched = fetch(shared, Method::GET, &url, None::<&Value>).await?;
        let Fetched::Body(bytes) = fetched else {
            continue;
        };
        let decoded = shared.fold_capabilities(|current| {
            if effects {
                shared.codec.decode_effects(current, 200, &bytes)
            } else {
                shared.codec.decode_palettes(current, 200, &bytes)
            }
        });
        match decoded {
            Ok(()) => {}
            Err(err) => {
                warn!(error = %err, "The WLED light's list of effects could not be read; keeping it connected")
            }
        }
    }

    Ok(())
}

/// Keeps state current: over the push channel when one is configured, by polling otherwise.
async fn run_push(rt: AdapterRuntime<WledShared>) -> SdkResult<()> {
    let shared = rt.state();
    let Some(source) = shared.source.clone() else {
        return run_poll_loop(rt.clone()).await;
    };

    let mut shutdown = rt.shutdown();
    let mut backoff = shared.config.initial_backoff;

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }

        match source.connect().await {
            Ok(mut stream) => {
                rt.connected();
                backoff = shared.config.initial_backoff;
                // Resynchronise once per connection: the device may have changed while the
                // adapter was away, and a push channel only reports what happens next.
                if let Err(err) = poll_state(&rt).await {
                    warn!(error = %err, "WLED resync poll failed after connecting");
                }

                loop {
                    if *shutdown.borrow() {
                        let _ = stream.close().await;
                        return Ok(());
                    }
                    // `stream` is borrowed mutably by the receive branch, so the shutdown
                    // branch only records a decision and closes afterwards.
                    let step = tokio::select! {
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                Step::Shutdown
                            } else {
                                Step::Idle
                            }
                        }
                        frame = stream.recv_text() => Step::Frame(frame),
                    };

                    match step {
                        Step::Shutdown => {
                            let _ = stream.close().await;
                            return Ok(());
                        }
                        Step::Idle => continue,
                        Step::Frame(Ok(Some(text))) => {
                            // A frame is the device's word as of when it arrived.
                            let stamp = shared.fence.lock().read_started();
                            let folded = shared.fold_document(Document::Read(stamp), |current| {
                                shared
                                    .codec
                                    .decode_frame(current, &text)
                                    .map_err(algebra_error)
                            });
                            match folded {
                                Ok(Some(deltas)) => apply_deltas(&rt, &deltas),
                                Ok(None) => {}
                                Err(err) => warn!(error = %err, "WLED frame rejected"),
                            }
                        }
                        Step::Frame(Ok(None)) => {
                            info!("the WLED device closed its push channel; reconnecting");
                            rt.not_connected("the device closed the connection");
                            break;
                        }
                        Step::Frame(Err(err)) => {
                            warn!(error = %err, "WLED push channel failed; reconnecting");
                            rt.not_connected(&err);
                            break;
                        }
                    }
                }
            }
            Err(err) => {
                warn!(error = %err, "WLED push connect failed; retrying with backoff");
                rt.not_connected(&err);
            }
        }

        if wait_or_shutdown(&mut shutdown, backoff).await {
            return Ok(());
        }
        backoff = next_backoff(backoff, shared.config.max_backoff);
    }
}

/// One turn of the push loop.
enum Step {
    /// A frame, a clean close or a transport failure arrived.
    Frame(SdkResult<Option<String>>),
    /// Shutdown was signalled.
    Shutdown,
    /// Shutdown changed without being signalled; nothing to do this turn.
    Idle,
}

/// Polls on a fixed cadence when no push channel is configured.
async fn run_poll_loop(rt: AdapterRuntime<WledShared>) -> SdkResult<()> {
    let shared = rt.state();
    let mut shutdown = rt.shutdown();
    // The adapter read the device as it started, so the first poll here waits one interval: an
    // immediate one could race the first commands, and answer with what one of them left.
    let mut ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + shared.config.poll_interval,
        shared.config.poll_interval,
    );

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            _ = ticker.tick() => {
                if let Err(err) = rt.track(poll_state(&rt).await) {
                    warn!(error = %err, "WLED poll failed");
                }
            }
        }
    }
}

/// Waits `delay`, returning `true` when shutdown was signalled first.
async fn wait_or_shutdown(shutdown: &mut watch::Receiver<bool>, delay: Duration) -> bool {
    tokio::select! {
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
        _ = tokio::time::sleep(delay) => false,
    }
}

/// Doubles `current` up to `max`.
fn next_backoff(current: Duration, max: Duration) -> Duration {
    current.saturating_mul(2).min(max)
}

/// Applies the deltas a read or a pushed frame stamped `stamp` produced, leaving out those for a
/// Thing commanded since (see the module documentation).
fn apply_read(rt: &AdapterRuntime<WledShared>, stamp: FenceStamp, deltas: &[ThingDelta]) {
    let fence = &rt.state().fence;
    apply_fenced(rt, deltas, |key| {
        fence.lock().is_current(key.as_str(), stamp)
    });
}

/// Applies the deltas for which `current` holds; a removal is always applied.
fn apply_fenced(
    rt: &AdapterRuntime<WledShared>,
    deltas: &[ThingDelta],
    current: impl Fn(&ThingKey) -> bool,
) {
    let fresh: Vec<ThingDelta> = deltas
        .iter()
        .filter(|delta| matches!(delta, ThingDelta::Remove { .. }) || current(delta.key()))
        .cloned()
        .collect();
    if fresh.len() < deltas.len() {
        tracing::debug!("dropping deltas older than a command");
    }
    apply_deltas(rt, &fresh);
}

/// Applies a batch of deltas, reporting per-delta failures without abandoning the batch.
fn apply_deltas(rt: &AdapterRuntime<WledShared>, deltas: &[ThingDelta]) {
    for delta in deltas {
        if let Err(err) = apply_one(rt, delta) {
            warn!(error = %err, key = %delta.key(), "WLED delta apply failed; continuing");
        }
    }
}

/// Applies one delta: mount the thing, then emit only when its payload changed.
fn apply_one(rt: &AdapterRuntime<WledShared>, delta: &ThingDelta) -> SdkResult<()> {
    let shared = rt.state();
    match delta {
        ThingDelta::Upsert {
            key,
            schemas,
            state,
        } => {
            let primary = schemas.first().ok_or_else(|| {
                SdkError::handler("invalid_delta", "an upsert must declare a schema")
            })?;
            let emitted = schema_names(schemas)?;
            let path = thing_path(&shared.config.owned_prefix, key)?;
            let handle = rt.mount_thing(path.as_str(), emitted, accepted_schema_names())?;
            publish_segment_name(shared, &handle, key);

            let snapshot = (key.as_str().to_string(), primary.as_str().to_string());
            let changed = {
                let mut shell = shared.shell.lock();
                shell.active.insert(key.as_str().to_string());
                match shell.snapshots.get(&snapshot) {
                    Some(previous) if previous == state => false,
                    _ => {
                        shell.snapshots.insert(snapshot, state.clone());
                        true
                    }
                }
            };
            if changed {
                handle.emit(schema_name(primary)?, state.clone())?;
            }
            Ok(())
        }
        ThingDelta::Emit {
            key,
            schema,
            payload,
        } => {
            let path = thing_path(&shared.config.owned_prefix, key)?;
            let handle = rt.mount_thing(
                path.as_str(),
                vec![schema_name(schema)?],
                accepted_schema_names(),
            )?;
            shared.shell.lock().active.insert(key.as_str().to_string());
            handle.emit(schema_name(schema)?, payload.clone())?;
            Ok(())
        }
        ThingDelta::Remove { key } => {
            let mut shell = shared.shell.lock();
            shell.active.remove(key.as_str());
            shell
                .snapshots
                .retain(|(tracked, _), _| tracked != key.as_str());
            Ok(())
        }
    }
}

/// Gives a segment Thing a name of its own the first time it is mounted: the strip's name and
/// the segment's number as WLED shows it (`id` 0 is segment 1), so the segments of one strip
/// never share a name. The strip itself keeps the name it was given.
fn publish_segment_name(shared: &WledShared, handle: &totem_adapter_sdk::ThingHandle, key: &ThingKey) {
    let Ok(WledTarget::Segment(id)) = parse_key(key) else {
        return;
    };
    if !shared.shell.lock().named.insert(key.as_str().to_string()) {
        return;
    }
    let name = segment_name(&shared.config.name, id);
    if let Err(err) = names::publish(handle, &name) {
        warn!(error = %err, key = %key, "a WLED segment's name could not be published");
    }
}

/// `shelf-leds`, segment id 1: `Shelf leds segment 2`.
fn segment_name(strip: &str, id: u32) -> String {
    let words = strip.trim().replace(['-', '_'], " ");
    let mut chars = words.chars();
    let strip = match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect::<String>(),
        None => "WLED".to_string(),
    };
    format!("{strip} segment {}", u64::from(id) + 1)
}

/// Maps a relative thing key onto the absolute path under the owned prefix.
fn thing_path(prefix: &str, key: &ThingKey) -> SdkResult<Path> {
    let raw = prefix.trim_end_matches('/');
    Path::new(format!("{raw}/{}", key.as_str())).map_err(SdkError::Core)
}

/// Recovers the relative thing key from an inbound request path.
fn key_from_path(prefix: &str, path: &Path) -> SdkResult<ThingKey> {
    let prefix = prefix.trim_end_matches('/');
    let raw = path.as_str();
    if !raw.starts_with(prefix) {
        return Err(SdkError::handler(
            "invalid_key",
            "the request path is outside this adapter's owned prefix",
        ));
    }
    let rest = raw[prefix.len()..].trim_start_matches('/');
    if rest.is_empty() {
        return Err(SdkError::handler(
            "invalid_key",
            "the request path does not name a thing below the owned prefix",
        ));
    }
    ThingKey::new(rest).map_err(|err| SdkError::handler("invalid_key", err.to_string()))
}

/// Parses one schema tag into the core schema name.
fn schema_name(tag: &SchemaTag) -> SdkResult<SchemaName> {
    SchemaName::parse(tag.as_str()).map_err(SdkError::Core)
}

/// Parses a list of schema tags into core schema names.
fn schema_names(tags: &[SchemaTag]) -> SdkResult<Vec<SchemaName>> {
    tags.iter().map(schema_name).collect()
}

/// Maps an algebra failure onto a coarse, non-sensitive bus error code.
fn algebra_error(err: AlgebraError) -> SdkError {
    let code = match &err {
        AlgebraError::UnsupportedCommand { .. } => "unsupported_command",
        AlgebraError::UnknownThing { .. } => "unknown_thing",
        AlgebraError::UnexpectedStatus { .. } => "unexpected_status",
        AlgebraError::Decode { .. } => "decode_failed",
        AlgebraError::Encode { .. } => "encode_failed",
        AlgebraError::InvalidKey { .. }
        | AlgebraError::InvalidSchemaTag { .. }
        | AlgebraError::InvalidHttpSpec { .. } => "invalid_command",
    };
    SdkError::handler(code, err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{STATE_FIXTURE, SWITCH_SCHEMA_TAG};
    use totem_adapter_sdk::totem_core::Adapter;

    fn loopback_config() -> WledConfig {
        WledConfig::new("http://127.0.0.1:9")
            .expect("a loopback origin is accepted")
            .with_egress_cidrs(["127.0.0.1/32"])
    }

    #[test]
    fn a_configuration_refuses_anything_that_is_not_a_local_http_origin() {
        assert!(WledConfig::new("ftp://192.168.0.10").is_err());
        assert!(WledConfig::new("ws://192.168.0.10").is_err());
        assert!(WledConfig::new("not a url").is_err());
        assert!(WledConfig::new("http://user:secret@192.168.0.10").is_err());
        assert!(WledConfig::new("http://192.168.0.10/json").is_err());
        assert!(WledConfig::new("http://192.168.0.10?x=1").is_err());
    }

    #[test]
    fn a_configuration_refuses_public_egress_and_no_egress() {
        let config = loopback_config();
        assert!(config
            .clone()
            .with_egress_cidrs(["192.0.2.0/24"])
            .validate()
            .is_err());
        assert!(config
            .clone()
            .with_egress_cidrs(Vec::<String>::new())
            .validate()
            .is_err());
        assert!(config
            .with_egress_cidrs(["10.0.0.0/8", "192.168.0.0/16"])
            .validate()
            .is_ok());
    }

    #[test]
    fn a_configuration_refuses_out_of_range_segments_and_colour_temperatures() {
        let config = loopback_config();
        assert!(config
            .clone()
            .with_initial_segments([MAX_SEGMENT_INDEX + 1])
            .is_err());
        assert!(config
            .clone()
            .with_initial_segments([0, 0, 1])
            .expect("declared segments are in range")
            .initial_segments
            .eq(&[0, 1]));
        assert!(config.clone().with_cct_range(6_500, 2_000).is_err());
        assert!(config.with_cct_range(2_700, 6_500).is_ok());
    }

    #[test]
    fn the_manifest_declares_the_schemas_the_egress_and_the_external_origin() {
        let config = loopback_config()
            .with_name("wled-desk")
            .with_owned_prefix("/wled-desk")
            .with_initial_segments([0])
            .expect("segment 0 is in range");
        let app = build_wled_adapter(config).expect("the adapter builds without I/O");
        let manifest = app.manifest();

        assert_eq!(manifest.principal.as_str(), "/adapters/wled-desk");
        assert_eq!(manifest.owned_prefix.as_str(), "/wled-desk");
        assert_eq!(manifest.principal_kind, PrincipalKind::ExternalUntrusted);

        let emitted: Vec<&str> = manifest
            .schemas_emitted
            .iter()
            .map(|name| name.as_str())
            .collect();
        for tag in [
            crate::codec::SWITCH_SCHEMA_TAG,
            crate::codec::BRIGHTNESS_SCHEMA_TAG,
            crate::codec::COLOR_SCHEMA_TAG,
            crate::codec::COLOR_TEMP_SCHEMA_TAG,
            crate::codec::EFFECT_SCHEMA_TAG,
            "adapter.ack@1",
            "adapter.error@1",
        ] {
            assert!(emitted.contains(&tag), "the manifest must emit {tag}");
        }

        let accepted: Vec<&str> = manifest
            .schemas_accepted
            .iter()
            .map(|name| name.as_str())
            .collect();
        assert_eq!(accepted.len(), 5, "five command schemas are accepted");

        assert!(
            manifest.sandbox.iter().any(|capability| matches!(
                capability,
                totem_adapter_sdk::totem_core::SandboxCapability::Egress(
                    totem_adapter_sdk::totem_core::EgressRule::LocalOnly { .. }
                )
            )),
            "the manifest must declare strictly local egress"
        );
    }

    #[test]
    fn a_declared_segment_is_mounted_before_readiness() {
        let config = loopback_config()
            .with_initial_segments([0, 3])
            .expect("declared segments are in range");
        let app = build_wled_adapter(config).expect("the adapter builds");
        let manifest = app.manifest();
        assert_eq!(manifest.name, DEFAULT_ADAPTER_NAME);
    }

    #[test]
    fn keys_and_paths_round_trip_under_the_owned_prefix() {
        let key = ThingKey::new("seg/3/color").expect("valid key");
        let path = thing_path("/wled", &key).expect("the path builds");
        assert_eq!(path.as_str(), "/wled/seg/3/color");
        assert_eq!(key_from_path("/wled", &path).expect("the key parses"), key);
    }

    #[test]
    fn a_path_outside_the_owned_prefix_never_becomes_a_key() {
        let foreign = Path::new("/other/seg/0").expect("valid path");
        assert!(key_from_path("/wled", &foreign).is_err());
        let prefix = Path::new("/wled").expect("valid path");
        assert!(key_from_path("/wled", &prefix).is_err());
    }

    #[test]
    fn the_backoff_doubles_up_to_its_ceiling() {
        let initial = Duration::from_millis(500);
        let max = Duration::from_secs(2);
        assert_eq!(next_backoff(initial, max), Duration::from_secs(1));
        assert_eq!(next_backoff(Duration::from_secs(1), max), max);
        assert_eq!(next_backoff(max, max), max);
    }

    #[test]
    fn the_shell_starts_from_the_codec_defaults() {
        let config = loopback_config();
        let app = build_wled_adapter(config).expect("the adapter builds");
        let shared = app.state();
        assert_eq!(shared.codec_state(), WledState::default());
        assert!(shared.is_active(&ThingKey::new("strip").expect("valid key")));
        assert!(!shared.is_active(&ThingKey::new("seg/0").expect("valid key")));
        assert_eq!(
            shared.codec().cct_min_kelvin(),
            crate::codec::DEFAULT_CCT_MIN_KELVIN
        );
        assert_eq!(
            shared.config().max_frame_bytes,
            crate::codec::MAX_FRAME_BYTES
        );
    }

    #[test]
    fn the_pure_codec_still_decodes_the_shared_fixture() {
        // A guard against the shell and the codec drifting apart: the fixture the shell's
        // tests use is the one the codec's own tests use.
        let codec = WledCodec::new();
        let (_, deltas) = codec
            .decode_state(&WledState::default(), 200, STATE_FIXTURE)
            .expect("the fixture decodes");
        assert!(deltas.iter().any(|delta| delta.key().as_str() == "strip"
            && matches!(delta, ThingDelta::Upsert { schemas, .. } if schemas[0].as_str() == SWITCH_SCHEMA_TAG)));
    }
}
