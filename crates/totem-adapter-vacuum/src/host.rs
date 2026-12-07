//! Host-side mounting for the pure Valetudo codec.
//!
//! Everything in this module is host policy, never device logic:
//!
//! - [`VacuumConfig`] expresses the usual deployment as one value: the robot origin, the local
//!   CIDRs it may reach, the poll cadence, which transport carries a command, and the MQTT
//!   topic base when one is used;
//! - [`build_vacuum_adapter`] and [`VacuumAdapter`] turn that configuration into an
//!   [`AdapterApp`](totem_adapter_sdk::AdapterApp) - a standard
//!   [`totem_core::Adapter`](totem_adapter_sdk::totem_core::Adapter) - whose request handler,
//!   startup hook and background loop all delegate every protocol decision to
//!   [`VacuumCodec`](crate::codec::VacuumCodec);
//! - [`VacuumShared`] is the only mutable state the shell owns: the codec's own state, which
//!   thing keys are mounted, and the last payload emitted per thing so an unchanged reading is
//!   not re-emitted.
//!
//! The codec sees none of it. It names no origin, holds no credential, opens no socket, reads
//! no clock and takes no lock, so a recorded state document replays to exactly the same deltas
//! as a live one.
//!
//! # Egress
//!
//! A Valetudo robot is a LAN device reached over plaintext HTTP, so:
//!
//! - the device base URL must be an `http://` or `https://` origin with no credentials, no
//!   query, no fragment and no path;
//! - every declared egress CIDR must be strictly local
//!   ([`is_strictly_local_cidr`]), so a configuration can never grant this adapter internet
//!   egress;
//! - every HTTP request is validated against that policy - host *and* every resolved IP -
//!   before a socket is opened, which blocks cloud metadata endpoints and defeats DNS
//!   rebinding.
//!
//! # Authentication
//!
//! Valetudo's local REST API is unauthenticated by design: the whole point of the firmware is
//! that the robot needs no cloud and no account. This adapter therefore declares no credential
//! at all - there is no handle to leak - and it is the operator's job to keep the robot on a
//! trusted LAN, because anything that can reach port 80 can drive it.
//!
//! # An older answer never overwrites a newer one
//!
//! Polls run in the background task while Request handlers send REST commands on their own
//! connections, so answers can arrive in any order: a poll read sent before a command can be
//! answered after the command's reply was folded back, and of two commands to the robot the older
//! one can be answered last. Each describes the robot before the newer change. Every read and
//! REST command is stamped in the SDK's [`StateFence`] when it goes out, and a delta the fence
//! calls stale is not applied. A superseded command is still acknowledged; the next poll
//! publishes the robot's state again. MQTT messages carry no sequence, so one the robot sent
//! before a command but that arrives after its reply cannot be told from a later change.
//!
//! The codec's own state (status, battery, fan speed, segments) is folded from poll answers,
//! MQTT messages and REST command replies. Each thing's fields are folded in, and its delta
//! applied, only when the document is not older than the one that thing was last folded from: a
//! poll answer counts from when it was asked for, an MQTT message from when it arrived, a command
//! reply from when the command went out. An overlapping poll started while a command is in flight
//! may still describe the robot before the command took effect, so the command's own reply wins
//! for the commanded thing while never overwriting a newer poll's reading for another thing such
//! as the battery. The fence check and fold share one lock, so nothing learned while a command
//! was awaiting its reply is lost, and a command that brings back no document leaves the state
//! alone.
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
use totem_adapter_sdk::http::{EgressPolicy, HttpClient, HttpClientConfig};
use totem_adapter_sdk::totem_core::{
    is_strictly_local_cidr, Adapter, AdapterManifest, Path, PrincipalKind, SchemaName,
};
use totem_adapter_sdk::{
    adapter_ack_name, adapter_ack_schema, AdapterApp, AdapterRuntime, AlgebraError, FenceStamp,
    HandlerResponse, HttpSpec, RequestContext, SchemaTag, SdkError, SdkResult, StateFence,
    ThingDelta, ThingKey,
};
use tracing::{info, warn};
use url::Url;

use crate::codec::{
    MqttMessage, MqttTopicBase, VacuumCodec, VacuumCommand, VacuumState, BATTERY_KEY, ROBOT_KEY,
    STATE_PATH,
};
use crate::mqtt::VacuumMqttBridge;
use crate::schemas::{
    accepted_schema_names, battery, emitted_schema_names, vacuum, vacuum_schemas,
};

/// Local-network egress CIDR a robot typically lives on.
///
/// `192.168.0.0/16` is one of the three RFC 1918 private blocks, never a real host address. It
/// is a private range the core accepts as strictly local, so a host that starts from this
/// placeholder gets a manifest that validates and still cannot reach the public internet. A
/// deployment should narrow it to the subnet its robot actually sits on.
pub const DEFAULT_DEVICE_CIDRS: &[&str] = &["192.168.0.0/16"];

/// Default adapter name, also the last segment of its derived principal.
pub const DEFAULT_ADAPTER_NAME: &str = "vacuum";

/// Default prefix the adapter owns on the bus.
pub const DEFAULT_OWNED_PREFIX: &str = "/vacuum";

/// Default cadence of the state poll.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Default per-request timeout for a local robot.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Default TCP connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default MQTT topic prefix a Valetudo robot is published under.
pub const DEFAULT_MQTT_TOPIC_PREFIX: &str = "valetudo";

/// Largest HTTP response body the shell will buffer (512 KiB).
///
/// The pure codec refuses a state document above its own smaller bound, so this only stops a
/// hostile peer from making the client allocate first.
pub const MAX_RESPONSE_BYTES: usize = 512 * 1024;

/// How long the loop waits after an MQTT transport failure before asking again.
const MQTT_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Which transport carries a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CommandTransport {
    /// Every command is an HTTP request. The default, and the only transport that needs no
    /// broker.
    #[default]
    Rest,
    /// Every command is an MQTT publish; no HTTP request is made for a command.
    Mqtt,
    /// Both: the command is sent over HTTP *and* published. Useful when a second controller
    /// mirrors the robot's state from the broker and must see the command too.
    Both,
}

impl CommandTransport {
    /// Whether this transport performs the HTTP request.
    #[must_use]
    pub const fn uses_rest(self) -> bool {
        matches!(self, Self::Rest | Self::Both)
    }

    /// Whether this transport publishes over MQTT.
    #[must_use]
    pub const fn uses_mqtt(self) -> bool {
        matches!(self, Self::Mqtt | Self::Both)
    }
}

/// The usual Valetudo deployment, expressed as host policy.
///
/// Every field is public because other host code reads it, and every field may therefore be
/// mutated after construction. [`VacuumConfig::validate`] re-runs on [`build_vacuum_adapter`],
/// so mutating a field cannot smuggle a public CIDR or a credential-bearing URL past the egress
/// rules.
#[derive(Debug, Clone)]
pub struct VacuumConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Origin every relative request is resolved against.
    pub device_base_url: String,
    /// Strictly local CIDRs the adapter may reach.
    pub egress_cidrs: Vec<String>,
    /// Cadence of the state poll.
    pub poll_interval: Duration,
    /// Per-request timeout handed to the HTTP client.
    pub request_timeout: Duration,
    /// TCP connect timeout handed to the HTTP client.
    pub connect_timeout: Duration,
    /// Which transport carries a command.
    pub command_transport: CommandTransport,
    /// MQTT topic prefix the robot is published under.
    pub mqtt_topic_prefix: String,
    /// MQTT robot id, which is the second half of the topic base. Required for any transport
    /// that publishes.
    pub mqtt_robot_id: Option<String>,
}

impl VacuumConfig {
    /// Creates a configuration with Valetudo's defaults for one robot origin.
    ///
    /// Defaults: name [`DEFAULT_ADAPTER_NAME`], owned prefix [`DEFAULT_OWNED_PREFIX`], egress
    /// [`DEFAULT_DEVICE_CIDRS`], a 30 second poll, five second timeouts and commands over REST.
    ///
    /// # Errors
    ///
    /// Every error [`VacuumConfig::validate`] reports.
    pub fn new(device_base_url: impl Into<String>) -> SdkResult<Self> {
        let config = Self {
            name: DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            device_base_url: device_base_url.into().trim_end_matches('/').to_string(),
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            command_transport: CommandTransport::Rest,
            mqtt_topic_prefix: DEFAULT_MQTT_TOPIC_PREFIX.to_string(),
            mqtt_robot_id: None,
        };
        config.validate()?;
        Ok(config)
    }

    /// Re-checks every rule [`VacuumConfig::new`] enforces.
    ///
    /// The rules are:
    ///
    /// - the device base URL is an `http://` or `https://` origin carrying no credentials, no
    ///   query, no fragment and no path beyond `/`;
    /// - at least one egress CIDR is declared and every one of them is strictly local, so this
    ///   adapter can never be granted internet egress;
    /// - a declared MQTT robot id, together with the topic prefix, forms a valid topic base;
    /// - a command transport that publishes has a robot id to publish under.
    ///
    /// # Errors
    ///
    /// [`SdkError::InvalidUrl`] for a base URL that breaks the origin rule,
    /// [`SdkError::EgressDenied`] for a missing or non-local CIDR, and [`SdkError::Handler`] for
    /// an unusable MQTT topic base or a publishing transport with no robot id. No message ever
    /// echoes a credential.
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

        if let Some(robot) = &self.mqtt_robot_id {
            MqttTopicBase::new(self.mqtt_topic_prefix.clone(), robot.clone())
                .map_err(algebra_error)?;
        }
        if self.command_transport.uses_mqtt() && self.mqtt_robot_id.is_none() {
            return Err(SdkError::handler(
                "invalid_config",
                "a command transport that publishes needs an mqtt_robot_id",
            ));
        }
        Ok(())
    }

    /// Sets the adapter name.
    ///
    /// The default is not per device, so a second robot needs its own name or it would claim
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

    /// Sets the state poll cadence (clamped to at least 100 ms).
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(Duration::from_millis(100));
        self
    }

    /// Sets the per-request timeout (clamped to at least 1 ms).
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Sets the TCP connect timeout (clamped to at least 1 ms).
    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Sets which transport carries a command.
    #[must_use]
    pub fn with_command_transport(mut self, transport: CommandTransport) -> Self {
        self.command_transport = transport;
        self
    }

    /// Declares the MQTT robot id, which makes the topic base `<prefix>/<robot>`.
    #[must_use]
    pub fn with_mqtt_robot_id(mut self, robot_id: impl Into<String>) -> Self {
        self.mqtt_robot_id = Some(robot_id.into());
        self
    }

    /// Sets the MQTT topic prefix.
    #[must_use]
    pub fn with_mqtt_topic_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.mqtt_topic_prefix = prefix.into();
        self
    }
}

/// Everything the shell owns between requests, polls and messages.
#[derive(Debug, Default)]
struct ShellState {
    /// The pure codec's own state.
    codec_state: VacuumState,
    /// Thing keys that are currently mounted, so a command for a removed thing is refused.
    active: BTreeSet<String>,
    /// The last payload emitted per `(thing key, schema tag)`, so an unchanged reading is not
    /// re-emitted.
    snapshots: BTreeMap<(String, String), Value>,
    /// Orders REST reads and commands per Thing; see the module documentation.
    fence: StateFence,
    /// When the document each thing's fields in `codec_state` were last folded from was asked
    /// for, received or sent.
    folded_as_of: BTreeMap<String, Document>,
}

impl ShellState {
    /// Folds one poll answer per thing, applying only keys still current in the fence and not
    /// older than the document each key was last folded from.
    fn fold_read(
        &mut self,
        stamp: FenceStamp,
        decode: impl FnOnce(&VacuumState) -> Result<(VacuumState, Vec<ThingDelta>), AlgebraError>,
    ) -> Result<Vec<ThingDelta>, AlgebraError> {
        let (next, deltas) = decode(&self.codec_state)?;
        let doc = Document::Read(stamp);
        let mut accepted = Vec::with_capacity(deltas.len());
        for delta in deltas {
            let key = delta.key().as_str();
            if self.fence.is_current(key, stamp)
                && doc.is_not_older_than(self.folded_as_of.get(key).copied(), false)
            {
                merge_thing_state(&mut self.codec_state, &next, key);
                self.folded_as_of.insert(key.to_string(), doc);
                accepted.push(delta);
            }
        }
        Ok(accepted)
    }

    /// Folds one REST command reply per thing.
    ///
    /// For `target` (the commanded thing), an overlapping read at `stamp` may have observed the
    /// robot before the command took effect, so the command's reply still folds when `publish` is
    /// true and no later read or command has folded. For any other thing in the same state
    /// document (such as the battery), a read at `stamp` left after the command went out and wins
    /// over this reply.
    fn fold_command_reply(
        &mut self,
        stamp: FenceStamp,
        target: &str,
        publish: bool,
        decode: impl FnOnce(&VacuumState) -> Result<(VacuumState, Vec<ThingDelta>), AlgebraError>,
    ) -> Result<Vec<ThingDelta>, AlgebraError> {
        let (next, deltas) = decode(&self.codec_state)?;
        let doc = Document::Command(stamp);
        let mut accepted = Vec::with_capacity(deltas.len());
        for delta in deltas {
            let key = delta.key().as_str();
            let is_target = key == target;
            let current = if is_target {
                publish
            } else {
                self.fence.is_current(key, stamp)
            };
            if current && doc.is_not_older_than(self.folded_as_of.get(key).copied(), is_target) {
                merge_thing_state(&mut self.codec_state, &next, key);
                self.folded_as_of.insert(key.to_string(), doc);
                accepted.push(delta);
            }
        }
        Ok(accepted)
    }

    /// Folds one inbound MQTT message, stamping only the things whose state changed as of arrival.
    fn fold_mqtt(
        &mut self,
        decode: impl FnOnce(&VacuumState) -> Result<(VacuumState, Vec<ThingDelta>), AlgebraError>,
    ) -> Result<Vec<ThingDelta>, AlgebraError> {
        let stamp = self.fence.read_started();
        let doc = Document::Read(stamp);
        let (next, deltas) = decode(&self.codec_state)?;
        let robot_changed = self.codec_state.status != next.status
            || self.codec_state.fan_speed != next.fan_speed
            || self.codec_state.error_code != next.error_code
            || self.codec_state.segments != next.segments
            || self.codec_state.segments_known != next.segments_known
            || self.codec_state.presets != next.presets
            || self.codec_state.presets_known != next.presets_known;
        let battery_changed = self.codec_state.battery_level != next.battery_level
            || self.codec_state.charging != next.charging;
        self.codec_state = next;
        if robot_changed {
            self.folded_as_of.insert(ROBOT_KEY.to_string(), doc);
        }
        if battery_changed {
            self.folded_as_of.insert(BATTERY_KEY.to_string(), doc);
        }
        Ok(deltas)
    }

    /// Folds a capability document directly without stamping per-thing readings.
    fn fold_unstamped(
        &mut self,
        decode: impl FnOnce(&VacuumState) -> Result<(VacuumState, Vec<ThingDelta>), AlgebraError>,
    ) -> Result<Vec<ThingDelta>, AlgebraError> {
        let (next, deltas) = decode(&self.codec_state)?;
        self.codec_state = next;
        Ok(deltas)
    }
}

/// Copies the fields owned by `key` from `next` into `target`.
fn merge_thing_state(target: &mut VacuumState, next: &VacuumState, key: &str) {
    match key {
        ROBOT_KEY => {
            target.status = next.status;
            target.fan_speed = next.fan_speed.clone();
            target.error_code = next.error_code.clone();
            target.segments = next.segments.clone();
            target.segments_known = next.segments_known;
            target.presets = next.presets.clone();
            target.presets_known = next.presets_known;
            target.synced |= next.synced;
        }
        BATTERY_KEY => {
            target.battery_level = next.battery_level;
            target.charging = next.charging;
            target.synced |= next.synced;
        }
        _ => {}
    }
}

/// Where a state document came from, and when, in the order the fence keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Document {
    /// A poll answer, stamped when the read went out, or an MQTT message, stamped when it
    /// arrived.
    Read(FenceStamp),
    /// A REST command reply, stamped when the command went out.
    Command(FenceStamp),
}

impl Document {
    /// Whether this document may be folded over a thing's state last folded from `folded`.
    ///
    /// For the thing a command targeted (`is_command_target`), an overlapping read stamped while
    /// the command was in flight carries the same stamp and may describe the robot before the
    /// command took effect, so `Command(this)` still folds over `Read(that)` when `this >= that`
    /// (a read started after the command settled has a strictly greater stamp). For any other
    /// thing carried in the same state document, a read at the command's own stamp left after the
    /// command went out and is newer, so `Command(this)` folds over `Read(that)` only when
    /// `this > that`.
    fn is_not_older_than(self, folded: Option<Document>, is_command_target: bool) -> bool {
        match (self, folded) {
            (_, None) => true,
            (Self::Read(this), Some(Self::Read(that) | Self::Command(that))) => this >= that,
            (Self::Command(this), Some(Self::Read(that))) => {
                if is_command_target {
                    this >= that
                } else {
                    this > that
                }
            }
            (Self::Command(this), Some(Self::Command(that))) => this >= that,
        }
    }
}

/// Shared state every hook and handler of one adapter instance reads.
pub struct VacuumShared {
    codec: VacuumCodec,
    config: VacuumConfig,
    client: HttpClient,
    mqtt: Option<Arc<dyn VacuumMqttBridge>>,
    topic_base: Option<MqttTopicBase>,
    shell: Mutex<ShellState>,
}

impl VacuumShared {
    /// The pure codec this shell runs.
    #[must_use]
    pub fn codec(&self) -> &VacuumCodec {
        &self.codec
    }

    /// The configuration this adapter was built from.
    #[must_use]
    pub fn config(&self) -> &VacuumConfig {
        &self.config
    }

    /// A snapshot of the pure codec's state.
    #[must_use]
    pub fn codec_state(&self) -> VacuumState {
        self.shell.lock().codec_state.clone()
    }

    /// Whether `key` is currently mounted and therefore commandable.
    #[must_use]
    pub fn is_active(&self, key: &ThingKey) -> bool {
        self.shell.lock().active.contains(key.as_str())
    }

    /// The MQTT bridge, when one was supplied.
    #[must_use]
    pub fn mqtt(&self) -> Option<&Arc<dyn VacuumMqttBridge>> {
        self.mqtt.as_ref()
    }

    /// The validated MQTT topic base, when a robot id was declared.
    #[must_use]
    pub fn topic_base(&self) -> Option<&MqttTopicBase> {
        self.topic_base.as_ref()
    }

    /// Resolves one spec the codec produced against the robot origin.
    fn url_for(&self, spec: &HttpSpec) -> SdkResult<String> {
        if !spec.query.is_empty() {
            return Err(SdkError::handler(
                "invalid_command",
                "a Valetudo request never carries a query",
            ));
        }
        Ok(format!(
            "{}{}",
            self.config.device_base_url.trim_end_matches('/'),
            spec.relative_path
        ))
    }
}

/// One HTTP exchange with the robot, as the shell sees it.
enum Fetched {
    /// A 2xx body.
    Body(Vec<u8>),
    /// A non-2xx status, which the pure codec - not the shell - turns into an error.
    Status(u16),
}

/// Performs one request through the egress-guarded client.
async fn fetch(
    shared: &VacuumShared,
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

/// Mounts the codec against one robot over REST only.
///
/// # Errors
///
/// [`VacuumConfig::validate`]'s errors, [`SdkError::EgressDenied`] when the egress policy is
/// refused, and any error from building the manifest.
pub fn build_vacuum_adapter(config: VacuumConfig) -> SdkResult<AdapterApp<VacuumShared>> {
    build_vacuum_adapter_with_mqtt(config, None)
}

/// Mounts the codec against one robot, optionally with an MQTT bridge.
///
/// The returned value is a standard [`totem_core::Adapter`](totem_adapter_sdk::totem_core::Adapter)
/// the supervisor can start. It registers both schemas, mounts both things, answers commands on
/// `vacuum@1`, resynchronises once before readiness and then keeps state current by polling and,
/// when a bridge is present, by folding inbound MQTT messages.
///
/// # Errors
///
/// Everything [`build_vacuum_adapter`] reports, plus [`SdkError::Handler`] when a publishing
/// command transport is configured without a bridge.
pub fn build_vacuum_adapter_with_mqtt(
    config: VacuumConfig,
    mqtt: Option<Arc<dyn VacuumMqttBridge>>,
) -> SdkResult<AdapterApp<VacuumShared>> {
    config.validate()?;
    if config.command_transport.uses_mqtt() && mqtt.is_none() {
        return Err(SdkError::handler(
            "invalid_config",
            "a command transport that publishes needs an MQTT bridge",
        ));
    }

    let policy = EgressPolicy::local_only(config.egress_cidrs.clone());
    let client = HttpClient::new(
        HttpClientConfig::new(policy)
            .connect_timeout(config.connect_timeout)
            .request_timeout(config.request_timeout)
            .max_response_bytes(MAX_RESPONSE_BYTES),
    )?;

    let topic_base = match &config.mqtt_robot_id {
        Some(robot) => Some(
            MqttTopicBase::new(config.mqtt_topic_prefix.clone(), robot.clone())
                .map_err(algebra_error)?,
        ),
        None => None,
    };

    // Both things exist before readiness, so a command is never rejected as an unknown thing
    // merely because the first poll has not landed yet.
    let mut shell = ShellState::default();
    for raw in [ROBOT_KEY, BATTERY_KEY] {
        let key = ThingKey::new(raw).map_err(algebra_error)?;
        shell.active.insert(key.as_str().to_string());
    }

    let shared = VacuumShared {
        codec: VacuumCodec::new(),
        config: config.clone(),
        client,
        mqtt,
        topic_base,
        shell: Mutex::new(shell),
    };

    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let glob = format!("{prefix}/**");

    let mut builder = AdapterApp::builder(config.name.clone(), prefix.clone())?
        .version(env!("CARGO_PKG_VERSION"))
        // Device-derived facts must stay tainted by the external device.
        .principal_kind(PrincipalKind::ExternalUntrusted)
        .register_schemas(vacuum_schemas())
        .register_schema(adapter_ack_schema())
        .emit_schemas(emitted_schema_names())
        .emit_schema(adapter_ack_name())
        .accept_schemas(accepted_schema_names())
        .egress_local_only(config.egress_cidrs.clone())
        .with_state(shared);

    builder = builder.mount_thing(
        format!("{prefix}/{ROBOT_KEY}"),
        vec![vacuum()],
        accepted_schema_names(),
    )?;
    builder = builder.mount_thing(format!("{prefix}/{BATTERY_KEY}"), vec![battery()], Vec::new())?;

    for schema in accepted_schema_names() {
        let glob = glob.clone();
        builder = builder.on_request::<VacuumCommand, _, _>(
            glob,
            schema,
            |req: RequestContext<VacuumShared>, cmd: VacuumCommand| async move {
                handle_command(req, cmd).await
            },
        )?;
    }

    let app = builder
        .on_init(|rt: AdapterRuntime<VacuumShared>| async move {
            // A robot that is not up yet must not stop the adapter from becoming ready: the
            // background loop keeps retrying.
            if let Err(err) = sync_capabilities(&rt).await {
                warn!(error = %err, "Could not read what the robot vacuum can do; carrying on");
            }
            if let Err(err) = poll_state(&rt).await {
                warn!(error = %err, "initial Valetudo poll failed; the loop will retry");
            }
            Ok(())
        })
        .on_run(|rt: AdapterRuntime<VacuumShared>| async move { run_loop(rt).await })
        .build()?;

    Ok(app)
}

/// A configured vacuum adapter, ready to hand to a supervisor.
///
/// A thin owner over [`AdapterApp`] so a caller has one value that carries both the
/// configuration it was built from and the running surface.
pub struct VacuumAdapter {
    config: VacuumConfig,
    app: AdapterApp<VacuumShared>,
}

impl VacuumAdapter {
    /// Builds an adapter that commands over REST.
    ///
    /// # Errors
    ///
    /// Everything [`build_vacuum_adapter`] reports.
    pub fn new(config: VacuumConfig) -> SdkResult<Self> {
        let app = build_vacuum_adapter(config.clone())?;
        Ok(Self { config, app })
    }

    /// Builds an adapter with an MQTT bridge.
    ///
    /// # Errors
    ///
    /// Everything [`build_vacuum_adapter_with_mqtt`] reports.
    pub fn with_mqtt(
        config: VacuumConfig,
        mqtt: Arc<dyn VacuumMqttBridge>,
    ) -> SdkResult<Self> {
        let app = build_vacuum_adapter_with_mqtt(config.clone(), Some(mqtt))?;
        Ok(Self { config, app })
    }

    /// The configuration this adapter was built from.
    #[must_use]
    pub fn config(&self) -> &VacuumConfig {
        &self.config
    }

    /// The manifest the supervisor will read.
    #[must_use]
    pub fn manifest(&self) -> &AdapterManifest {
        self.app.manifest()
    }

    /// The shared state the handlers and the loop read.
    #[must_use]
    pub fn shared(&self) -> &VacuumShared {
        self.app.state()
    }

    /// The underlying app, for a caller that wants to mount it directly.
    #[must_use]
    pub fn app(&self) -> &AdapterApp<VacuumShared> {
        &self.app
    }

    /// Consumes the wrapper and yields the app.
    #[must_use]
    pub fn into_app(self) -> AdapterApp<VacuumShared> {
        self.app
    }
}

/// Answers one command: validate it once, perform it, fold the reply, acknowledge.
///
/// # Errors
///
/// [`SdkError::Handler`] with a coarse code for anything the codec refused (`unknown_thing`,
/// `unsupported_command`, `decode_failed`, ...) and whatever the egress-guarded client or the
/// MQTT bridge reported. The robot's own reply text never reaches the bus.
async fn handle_command(
    req: RequestContext<VacuumShared>,
    cmd: VacuumCommand,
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
    // One validation for both transports: a command the codec refuses never reaches a robot
    // over HTTP *or* a broker.
    let plan = shared
        .codec
        .plan(&state, &key, &tag, &cmd)
        .map_err(algebra_error)?;

    let mut deltas: Vec<ThingDelta> = Vec::new();
    // Whether the REST reply may still be published, and the command's stamp.
    let mut fenced: Option<(FenceStamp, bool)> = None;

    if shared.config.command_transport.uses_rest() {
        let url = shared.url_for(&plan.rest)?;
        let method = Method::from_bytes(plan.rest.method.as_str().as_bytes())
            .map_err(|err| SdkError::handler("invalid_command", err.to_string()))?;
        let body: Option<Value> = match plan.rest.body.as_deref() {
            Some(bytes) => Some(serde_json::from_slice(bytes)?),
            None => None,
        };
        let stamp = shared.shell.lock().fence.command_started(key.as_str());
        let fetched = fetch(shared, method, &url, body.as_ref()).await;
        // Settle the command and fold any state reply under one lock, so no read or newer
        // command can slip between the fence transition and the state fold.
        let (publish, folded) = {
            let mut shell = shared.shell.lock();
            // False when a newer command to this Thing went out meanwhile: its reply, not this
            // one, describes the robot now.
            let publish = shell.fence.command_settled(key.as_str(), stamp);
            let bytes = match fetched {
                Ok(Fetched::Body(bytes)) => bytes,
                Ok(Fetched::Status(status)) => {
                    return Err(device_status_error(shared, &shell.codec_state, &key, status));
                }
                Err(err) => return Err(err),
            };
            let folded = shell
                .fold_command_reply(stamp, key.as_str(), publish, |current| {
                    let (next, produced, _payload) = shared
                        .codec
                        .decode_command_response(current, &key, 200, &bytes)?;
                    Ok((next, produced))
                })
                .map_err(algebra_error)?;
            (publish, folded)
        };
        fenced = Some((stamp, publish));
        deltas = folded;
    }

    if shared.config.command_transport.uses_mqtt() {
        let Some(bridge) = shared.mqtt() else {
            return Err(SdkError::handler(
                "invalid_config",
                "the command transport needs an MQTT bridge",
            ));
        };
        let Some(base) = shared.topic_base() else {
            return Err(SdkError::handler(
                "invalid_config",
                "the command transport needs an MQTT robot id",
            ));
        };
        let publish = shared
            .codec
            .encode_mqtt_command(base, &state, &key, &tag, cmd)
            .map_err(algebra_error)?;
        bridge.publish(&publish).await?;
    }

    match fenced {
        Some((stamp, publish)) => apply_fenced(&req.runtime, &deltas, |shell, delta_key| {
            let is_target = *delta_key == key;
            let current = if is_target {
                publish
            } else {
                shell.fence.is_current(delta_key.as_str(), stamp)
            };
            current
                && Document::Command(stamp)
                    .is_not_older_than(shell.folded_as_of.get(delta_key.as_str()).copied(), is_target)
        }),
        None => apply_deltas(&req.runtime, &deltas),
    }

    // The robot's reply body is never echoed back onto the bus: an accepted command is
    // acknowledged on the non-retained `adapter.ack@1`.
    Ok(HandlerResponse::with_schema(
        adapter_ack_name(),
        json!({ "ok": true }),
    ))
}

/// Turns a non-2xx robot status into the error the pure codec reports for it.
fn device_status_error(
    shared: &VacuumShared,
    state: &VacuumState,
    key: &ThingKey,
    status: u16,
) -> SdkError {
    match shared
        .codec
        .decode_command_response(state, key, status, b"")
    {
        Err(err) => algebra_error(err),
        // Unreachable for a non-2xx status, but a shell must never panic on a device reply.
        Ok(_) => SdkError::handler("device_error", format!("the robot answered HTTP {status}")),
    }
}

/// Reads the state document once and applies what it implies.
async fn poll_state(rt: &AdapterRuntime<VacuumShared>) -> SdkResult<()> {
    let shared = rt.state();
    let url = shared.url_for(&shared.codec.poll_spec())?;
    // Taken before the read goes out: a command sent after this makes its answer stale.
    let stamp = shared.shell.lock().fence.read_started();
    let fetched = fetch(shared, Method::GET, &url, None::<&Value>).await?;

    let bytes = match fetched {
        Fetched::Body(bytes) => bytes,
        Fetched::Status(status) => {
            return Err(algebra_error(AlgebraError::UnexpectedStatus {
                status,
                message: format!("Valetudo {STATE_PATH} returned HTTP {status}"),
            }));
        }
    };
    let deltas = shared
        .shell
        .lock()
        .fold_read(stamp, |current| {
            shared.codec.decode_state(current, 200, &bytes)
        })
        .map_err(algebra_error)?;
    apply_fenced(rt, &deltas, |shell, key| {
        shell.fence.is_current(key.as_str(), stamp)
            && Document::Read(stamp)
                .is_not_older_than(shell.folded_as_of.get(key.as_str()).copied(), false)
    });
    Ok(())
}

/// Reads the robot's capability lists.
///
/// Neither endpoint produces a thing on its own; they only narrow what a command may ask for,
/// so a missing or malformed answer is tolerated rather than fatal.
async fn sync_capabilities(rt: &AdapterRuntime<VacuumShared>) -> SdkResult<()> {
    let shared = rt.state();

    let fan_url = shared.url_for(&shared.codec.fan_speed_capability_spec())?;
    if let Fetched::Body(bytes) = fetch(shared, Method::GET, &fan_url, None::<&Value>).await? {
        match shared.shell.lock().fold_unstamped(|current| {
            shared.codec.decode_fan_speed_capability(current, 200, &bytes)
        }) {
            Ok(deltas) => apply_deltas(rt, &deltas),
            Err(err) => warn!(error = %err, "The robot vacuum's fan speeds could not be read"),
        }
    }

    let segments_url = shared.url_for(&shared.codec.map_segmentation_capability_spec())?;
    if let Fetched::Body(bytes) = fetch(shared, Method::GET, &segments_url, None::<&Value>).await? {
        match shared.shell.lock().fold_unstamped(|current| {
            shared
                .codec
                .decode_map_segmentation_capability(current, 200, &bytes)
        }) {
            Ok(deltas) => apply_deltas(rt, &deltas),
            Err(err) => warn!(error = %err, "The robot vacuum's room cleaning could not be read"),
        }
    }

    Ok(())
}

/// Keeps state current: by polling, and by folding inbound MQTT messages when a bridge exists.
async fn run_loop(rt: AdapterRuntime<VacuumShared>) -> SdkResult<()> {
    let shared = rt.state();
    let mut shutdown = rt.shutdown();
    // The adapter read the robot as it started, so the first poll here waits one interval: an
    // immediate one could race the first commands.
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
                    warn!(error = %err, "Valetudo poll failed");
                }
            }
            message = next_mqtt_message(shared) => {
                match message {
                    Some(message) => {
                        if let Some(base) = shared.topic_base() {
                            let folded = shared.shell.lock().fold_mqtt(|current| {
                                shared.codec.decode_mqtt_message(
                                    current,
                                    base,
                                    &message.topic,
                                    &message.payload,
                                )
                            });
                            match folded {
                                Ok(deltas) => apply_deltas(&rt, &deltas),
                                Err(err) => warn!(error = %err, "Valetudo MQTT message rejected"),
                            }
                        }
                    }
                    None => {
                        info!("the MQTT bridge delivered nothing; continuing with polling");
                        tokio::time::sleep(MQTT_RETRY_DELAY).await;
                    }
                }
            }
        }
    }
}

/// Awaits the next inbound MQTT message, or never resolves when no bridge is configured.
async fn next_mqtt_message(shared: &VacuumShared) -> Option<MqttMessage> {
    let Some(bridge) = shared.mqtt() else {
        return std::future::pending::<Option<MqttMessage>>().await;
    };
    match bridge.next_message().await {
        Ok(message) => message,
        Err(err) => {
            warn!(error = %err, "Valetudo MQTT bridge failed; backing off");
            tokio::time::sleep(MQTT_RETRY_DELAY).await;
            None
        }
    }
}

/// Applies the deltas for which `current` holds under the shell lock; a removal is always
/// applied.
fn apply_fenced(
    rt: &AdapterRuntime<VacuumShared>,
    deltas: &[ThingDelta],
    current: impl Fn(&ShellState, &ThingKey) -> bool,
) {
    for delta in deltas {
        if let Err(err) = apply_one_if(rt, delta, &current) {
            warn!(error = %err, key = %delta.key(), "Valetudo delta apply failed; continuing");
        }
    }
}

/// Applies a batch of deltas, reporting per-delta failures without abandoning the batch.
fn apply_deltas(rt: &AdapterRuntime<VacuumShared>, deltas: &[ThingDelta]) {
    apply_fenced(rt, deltas, |_, _| true);
}

/// Applies one delta: mount the thing, check `current` under the shell lock, then emit only when
/// its payload changed.
fn apply_one_if(
    rt: &AdapterRuntime<VacuumShared>,
    delta: &ThingDelta,
    current: &impl Fn(&ShellState, &ThingKey) -> bool,
) -> SdkResult<()> {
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
            let handle = rt.mount_thing(path.as_str(), emitted, accepted_for(key))?;

            let snapshot = (key.as_str().to_string(), primary.as_str().to_string());
            let changed = {
                let mut shell = shared.shell.lock();
                if !current(&shell, key) {
                    tracing::debug!(key = %key, "dropping delta older than a command");
                    return Ok(());
                }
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
                accepted_for(key),
            )?;
            {
                let mut shell = shared.shell.lock();
                if !current(&shell, key) {
                    tracing::debug!(key = %key, "dropping delta older than a command");
                    return Ok(());
                }
                shell.active.insert(key.as_str().to_string());
            }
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

/// The schemas a thing accepts commands on: only the robot can be commanded.
fn accepted_for(key: &ThingKey) -> Vec<SchemaName> {
    if key.as_str() == ROBOT_KEY {
        accepted_schema_names()
    } else {
        Vec::new()
    }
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
    use crate::codec::{VACUUM_SCHEMA_TAG, BATTERY_SCHEMA_TAG};
    use crate::mqtt::InMemoryMqtt;

    fn loopback_config() -> VacuumConfig {
        VacuumConfig::new("http://127.0.0.1:9")
            .expect("a loopback origin is accepted")
            .with_egress_cidrs(["127.0.0.1/32"])
    }

    #[test]
    fn a_configuration_refuses_anything_that_is_not_a_local_http_origin() {
        assert!(VacuumConfig::new("ftp://192.168.0.10").is_err());
        assert!(VacuumConfig::new("ws://192.168.0.10").is_err());
        assert!(VacuumConfig::new("not a url").is_err());
        assert!(VacuumConfig::new("http://user:secret@192.168.0.10").is_err());
        assert!(VacuumConfig::new("http://192.168.0.10/api").is_err());
        assert!(VacuumConfig::new("http://192.168.0.10?x=1").is_err());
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
    fn a_publishing_transport_needs_a_robot_id_and_a_bridge() {
        let config = loopback_config().with_command_transport(CommandTransport::Mqtt);
        assert!(
            config.validate().is_err(),
            "publishing without a robot id must be refused"
        );
        assert!(
            build_vacuum_adapter(config.clone()).is_err(),
            "publishing without a bridge must be refused"
        );

        let configured = config.with_mqtt_robot_id("robot-1");
        assert!(configured.validate().is_ok());
        assert!(build_vacuum_adapter(configured.clone()).is_err());
        assert!(build_vacuum_adapter_with_mqtt(configured, Some(Arc::new(InMemoryMqtt::new()))).is_ok());
    }

    #[test]
    fn a_hostile_mqtt_robot_id_is_refused() {
        for robot in ["robot/1", "robot+1", "robot#1", ""] {
            assert!(
                loopback_config()
                    .with_mqtt_robot_id(robot)
                    .validate()
                    .is_err(),
                "{robot:?} must be refused as an mqtt robot id"
            );
        }
    }

    #[test]
    fn the_manifest_declares_the_schemas_the_egress_and_the_external_origin() {
        let config = loopback_config()
            .with_name("vacuum-hall")
            .with_owned_prefix("/vacuum-hall");
        let adapter = VacuumAdapter::new(config).expect("the adapter builds without I/O");
        let manifest = adapter.manifest();

        assert_eq!(manifest.principal.as_str(), "/adapters/vacuum-hall");
        assert_eq!(manifest.owned_prefix.as_str(), "/vacuum-hall");
        assert_eq!(manifest.principal_kind, PrincipalKind::ExternalUntrusted);

        let emitted: Vec<&str> = manifest
            .schemas_emitted
            .iter()
            .map(|name| name.as_str())
            .collect();
        for tag in [VACUUM_SCHEMA_TAG, BATTERY_SCHEMA_TAG, "adapter.ack@1"] {
            assert!(emitted.contains(&tag), "the manifest must emit {tag}");
        }

        let accepted: Vec<&str> = manifest
            .schemas_accepted
            .iter()
            .map(|name| name.as_str())
            .collect();
        assert_eq!(accepted, vec![VACUUM_SCHEMA_TAG]);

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
    fn both_things_are_mounted_before_readiness() {
        let adapter = VacuumAdapter::new(loopback_config()).expect("the adapter builds");
        let shared = adapter.shared();
        assert_eq!(shared.codec_state(), VacuumState::default());
        assert!(shared.is_active(&ThingKey::new(ROBOT_KEY).expect("valid key")));
        assert!(shared.is_active(&ThingKey::new(BATTERY_KEY).expect("valid key")));
        assert!(!shared.is_active(&ThingKey::new("robot/segments").expect("valid key")));
        assert!(shared.mqtt().is_none());
        assert!(shared.topic_base().is_none());
    }

    #[test]
    fn an_mqtt_bridge_and_topic_base_are_visible_to_the_shell() {
        let config = loopback_config().with_mqtt_robot_id("robot-1");
        let adapter = VacuumAdapter::with_mqtt(config, Arc::new(InMemoryMqtt::new()))
            .expect("the adapter builds");
        assert!(adapter.shared().mqtt().is_some());
        assert_eq!(
            adapter
                .shared()
                .topic_base()
                .map(|base| base.base())
                .as_deref(),
            Some("valetudo/robot-1")
        );
        assert_eq!(adapter.config().command_transport, CommandTransport::Rest);
    }

    #[test]
    fn keys_and_paths_round_trip_under_the_owned_prefix() {
        let key = ThingKey::new(BATTERY_KEY).expect("valid key");
        let path = thing_path("/vacuum", &key).expect("the path builds");
        assert_eq!(path.as_str(), "/vacuum/robot/battery");
        assert_eq!(key_from_path("/vacuum", &path).expect("the key parses"), key);
    }

    #[test]
    fn a_path_outside_the_owned_prefix_never_becomes_a_key() {
        let foreign = Path::new("/other/robot").expect("valid path");
        assert!(key_from_path("/vacuum", &foreign).is_err());
        let prefix = Path::new("/vacuum").expect("valid path");
        assert!(key_from_path("/vacuum", &prefix).is_err());
    }

    #[test]
    fn only_the_robot_thing_accepts_commands() {
        assert_eq!(
            accepted_for(&ThingKey::new(ROBOT_KEY).expect("valid key")),
            accepted_schema_names()
        );
        assert!(accepted_for(&ThingKey::new(BATTERY_KEY).expect("valid key")).is_empty());
    }

    #[test]
    fn bounds_are_clamped_never_disabled() {
        let config = loopback_config()
            .with_poll_interval(Duration::ZERO)
            .with_request_timeout(Duration::ZERO)
            .with_connect_timeout(Duration::ZERO);
        assert_eq!(config.poll_interval, Duration::from_millis(100));
        assert_eq!(config.request_timeout, Duration::from_millis(1));
        assert_eq!(config.connect_timeout, Duration::from_millis(1));
    }

    #[test]
    fn a_request_never_carries_a_query() {
        let adapter = VacuumAdapter::new(loopback_config()).expect("the adapter builds");
        let mut spec = adapter.shared().codec.poll_spec();
        spec.query.push(("x".to_string(), "1".to_string()));
        assert!(adapter.shared().url_for(&spec).is_err());
    }

    #[test]
    fn an_overlapping_poll_does_not_drop_the_commanded_things_reply_or_lose_sibling_updates() {
        let codec = VacuumCodec::new();
        let mut shell = ShellState::default();
        let robot_key = ThingKey::new(ROBOT_KEY).expect("valid key");

        let initial = br#"{"attributes":[
            {"__class":"StatusStateAttribute","value":"docked","flag":"none"},
            {"__class":"BatteryStateAttribute","level":87,"flag":"charging"},
            {"__class":"FanSpeedStateAttribute","value":"medium"}
        ]}"#;
        let poll0 = shell.fence.read_started();
        shell
            .fold_read(poll0, |current| codec.decode_state(current, 200, initial))
            .expect("initial poll folds");

        // Command starts on "robot"; an overlapping poll starts at the same stamp and observes
        // the pre-command fan speed ("medium") alongside a newer battery level (40).
        let cmd_stamp = shell.fence.command_started(ROBOT_KEY);
        let overlap_poll = shell.fence.read_started();
        let overlap_doc = br#"{"attributes":[
            {"__class":"StatusStateAttribute","value":"docked","flag":"none"},
            {"__class":"BatteryStateAttribute","level":40,"flag":"charging"},
            {"__class":"FanSpeedStateAttribute","value":"medium"}
        ]}"#;
        let poll_deltas = shell
            .fold_read(overlap_poll, |current| {
                codec.decode_state(current, 200, overlap_doc)
            })
            .expect("overlapping poll folds");
        assert_eq!(poll_deltas.len(), 2);

        // Command settles with its confirmed "max" fan speed and older battery (87).
        let publish = shell.fence.command_settled(ROBOT_KEY, cmd_stamp);
        assert!(publish);
        let cmd_reply = br#"{"attributes":[
            {"__class":"StatusStateAttribute","value":"docked","flag":"none"},
            {"__class":"BatteryStateAttribute","level":87,"flag":"charging"},
            {"__class":"FanSpeedStateAttribute","value":"max"}
        ]}"#;
        let cmd_deltas = shell
            .fold_command_reply(cmd_stamp, ROBOT_KEY, publish, |current| {
                let (next, produced, _) =
                    codec.decode_command_response(current, &robot_key, 200, cmd_reply)?;
                Ok((next, produced))
            })
            .expect("command reply folds");

        // The commanded thing ("robot") folds and emits "max", while the sibling ("robot/battery")
        // keeps the overlapping poll's newer reading (40).
        let keys: Vec<&str> = cmd_deltas.iter().map(|d| d.key().as_str()).collect();
        assert_eq!(keys, vec![ROBOT_KEY]);
        assert_eq!(
            shell.codec_state.fan_speed.as_ref().map(|p| p.as_str()),
            Some("max")
        );
        assert_eq!(shell.codec_state.battery_level, Some(40));
    }
}
