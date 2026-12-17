//! Imperative shell for the Philips Hue CLIP v2 adapter.
//!
//! Everything here is effect: HTTPS discovery, the SSE session, Thing mounting, Fact emission
//! and outbound `PUT`s. Every decision — which paths exist, which schemas a Thing publishes,
//! which CLIP v2 resources a request addresses and what it sends — comes from
//! [`crate::pure_codec`], the pure functional core. This module never re-derives the Hue model
//! and never encodes a CLIP v2 payload itself.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use wrath_adapter_sdk::names;
use wrath_adapter_sdk::schemas::{
    self, BrightnessState, ColorTempState, SwitchState, TemperatureReading,
};
use wrath_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult, SseConfig,
    ThingHandle,
};
use wrath_adapter_sdk::wrath_core::{SchemaName, SchemaPattern};

use crate::bridge_http::BridgeHttpClient;
use crate::clip::{ClipDevice, ClipEventItem, ClipLight, ClipResourceRef, ClipResponse, ClipRoom};
use crate::path_store::PathStore;
use crate::payloads::{self, ColorRequest};
use crate::pure_codec;
use crate::pure_codec::{
    HueEffect, HueFact, HueInput, HueReducer, HueResourceType, HueSchema, PathAllocations, UpdateIntent,
};
use crate::transport::{parse_bridge_transport, BridgeTransport};

/// Default HTTP header name used by Philips Hue CLIP v2 bridges for application authentication.
pub const HUE_APP_KEY_HEADER: &str = "hue-application-key";

/// Default strictly local/private CIDRs permitted for local Hue Bridge communication.
pub const DEFAULT_LOCAL_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fd00::/8",
    "::1/128",
];

/// How the Hue Bridge `hue-application-key` secret is declared in the Adapter manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HueSecretMode {
    /// Local-only direct secret (`SecretMode::DirectLocalOnly`); valid only with `LocalOnly` egress.
    DirectLocal { handle: String },
    /// Opaque vault secret handle (`SecretMode::OpaqueHandle`).
    Opaque { handle: String },
}

impl Default for HueSecretMode {
    fn default() -> Self {
        Self::DirectLocal {
            handle: "hue_application_key".to_string(),
        }
    }
}

/// Configuration for [`HueAdapter`].
#[derive(Clone)]
pub struct HueAdapterConfig {
    pub adapter_name: String,
    pub owned_prefix: String,
    pub base_url: String,
    pub application_key: String,
    pub secret_mode: HueSecretMode,
    pub allowed_cidrs: Vec<String>,
    pub pinned_ca_pem: Option<Vec<u8>>,
    pub tls_spki_pin: Option<String>,
    /// Optional state directory where `rid -> path` allocations are persisted across restarts.
    ///
    /// When `None`, allocations remain in memory only (clean fallback for ephemeral test configs).
    pub state_dir: Option<PathBuf>,
    pub sse_initial_backoff: Duration,
    pub sse_max_backoff: Duration,
    /// Permits cleartext `http://` to a non-loopback bridge. Off by default: the application
    /// key would cross the network unencrypted.
    pub allow_insecure_http: bool,
}

impl fmt::Debug for HueAdapterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HueAdapterConfig")
            .field("adapter_name", &self.adapter_name)
            .field("owned_prefix", &self.owned_prefix)
            .field("base_url", &crate::pairing::sanitized_url(&self.base_url))
            .field("application_key", &"[REDACTED]")
            .field("secret_mode", &self.secret_mode)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("pinned_ca_pem_set", &self.pinned_ca_pem.is_some())
            .field("tls_spki_pin_set", &self.tls_spki_pin.is_some())
            .field("state_dir_set", &self.state_dir.is_some())
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

impl HueAdapterConfig {
    /// Creates a new local Hue Bridge configuration targeting `base_url` with `application_key`.
    pub fn new(base_url: impl Into<String>, application_key: impl Into<String>) -> Self {
        Self {
            adapter_name: "hue".to_string(),
            owned_prefix: "/hue".to_string(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            application_key: application_key.into(),
            secret_mode: HueSecretMode::default(),
            allowed_cidrs: DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            pinned_ca_pem: None,
            tls_spki_pin: None,
            state_dir: None,
            sse_initial_backoff: Duration::from_millis(100),
            sse_max_backoff: Duration::from_secs(30),
            allow_insecure_http: false,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into().trim_end_matches('/').to_string();
        self
    }

    pub fn with_secret_mode(mut self, mode: HueSecretMode) -> Self {
        self.secret_mode = mode;
        self
    }

    pub fn with_allowed_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// Pins TLS trust strictly to the supplied Hue Bridge CA certificate in PEM format.
    pub fn with_pinned_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.pinned_ca_pem = Some(pem.into());
        self
    }

    /// Pins TLS trust to a `sha256/<base64>` leaf SPKI pin captured during pairing.
    pub fn with_tls_spki_pin(mut self, pin: impl Into<String>) -> Self {
        self.tls_spki_pin = Some(pin.into());
        self
    }

    /// Sets the state directory used to persist `rid -> path` allocations across restarts.
    pub fn with_state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(dir.into());
        self
    }

    pub fn with_sse_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.sse_initial_backoff = initial;
        self.sse_max_backoff = max;
        self
    }

    /// Explicitly permits cleartext `http://` to a non-loopback bridge host.
    ///
    /// This never relaxes `https` verification: an `https` LAN bridge still needs its
    /// certificate pinned.
    pub fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }
}

type Inbox = mpsc::Sender<(HueInput, Option<usize>, oneshot::Sender<Vec<HueEffect>>)>;

#[derive(Clone)]
enum RunnerState {
    Stopped,
    Starting { inbox: Inbox },
    Running { inbox: Inbox, discovered: bool },
}

impl RunnerState {
    fn inbox(&self) -> Option<&Inbox> {
        match self {
            Self::Stopped => None,
            Self::Starting { inbox } | Self::Running { inbox, .. } => Some(inbox),
        }
    }

    fn owns(&self, inbox: &Inbox) -> bool {
        self.inbox().is_some_and(|owner| owner.same_channel(inbox))
    }

    fn ready(&self) -> bool {
        matches!(self, Self::Running { inbox, discovered: true } if !inbox.is_closed())
    }

    // The initial projection mounts lights first, then the optional services.
    fn after_projection(&self, input: &HueInput) -> Option<Self> {
        match (self, input) {
            (Self::Starting { inbox }, HueInput::Discovered { .. }) => Some(Self::Running {
                inbox: inbox.clone(),
                discovered: false,
            }),
            (Self::Running { inbox, .. }, HueInput::DiscoveredServices { .. }) => {
                Some(Self::Running {
                    inbox: inbox.clone(),
                    discovered: true,
                })
            }
            _ => None,
        }
    }
}

/// On cancellation, retire only this runner, preserving its last published allocations.
struct RunnerLease<'a> {
    tx: &'a watch::Sender<Arc<Session>>,
    inbox: &'a Inbox,
}

impl Drop for RunnerLease<'_> {
    fn drop(&mut self) {
        self.tx.send_if_modified(|current| {
            if !current.runner.owns(self.inbox) {
                return false;
            }
            Arc::make_mut(current).runner = RunnerState::Stopped;
            true
        });
    }
}

#[derive(Clone)]
enum PersistenceState {
    Clean { allocations: Arc<PathAllocations> },
    Dirty { allocations: Arc<PathAllocations> },
}

impl PersistenceState {
    fn allocations(&self) -> &PathAllocations {
        match self {
            Self::Clean { allocations } | Self::Dirty { allocations } => allocations,
        }
    }

    /// Retry failed writes even on inputs that leave the allocation table unchanged.
    /// Return whether readers need a new snapshot.
    fn update(&mut self, changed: Option<PathAllocations>, store: Option<&PathStore>) -> bool {
        let replaced = changed.is_some();
        let allocations = match (changed, &*self) {
            (Some(paths), _) => Arc::new(paths),
            (None, Self::Dirty { allocations }) => Arc::clone(allocations),
            (None, Self::Clean { .. }) => return false,
        };
        if let Some(store) = store {
            if let Err(err) = store.save(&allocations) {
                tracing::warn!(error = %err, "Could not persist Hue path allocations to disk");
                *self = Self::Dirty { allocations };
                return replaced;
            }
        } else if !replaced {
            return false;
        }
        *self = Self::Clean { allocations };
        true
    }
}

/// A restart keeps path reservations, not active devices or pending requests.
#[derive(Clone)]
struct Session {
    runner: RunnerState,
    persistence: PersistenceState,
}

impl Session {
    fn new(allocations: PathAllocations) -> Self {
        Self {
            runner: RunnerState::Stopped,
            persistence: PersistenceState::Clean {
                allocations: Arc::new(allocations),
            },
        }
    }

    // The receiver lives in the runner, including throughout each synchronous
    // save and its publication. The SDK aborts runners without joining them.
    async fn handoff(snapshot: watch::Receiver<Arc<Self>>) -> SdkResult<()> {
        let previous = snapshot.borrow().runner.inbox().cloned();
        if let Some(previous) = previous {
            previous.closed().await;
        }
        Ok(())
    }

    fn publish(&self, tx: &watch::Sender<Arc<Self>>, inbox: &Inbox) {
        tx.send_if_modified(|current| {
            if !current.runner.owns(inbox) {
                return false;
            }
            *current = Arc::new(self.clone());
            true
        });
    }
}

struct HueShell {
    session: watch::Receiver<Arc<Session>>,
    http: BridgeHttpClient,
    base_url: String,
}

/// Configured Philips Hue CLIP v2 Adapter wrapping a runnable [`AdapterApp`].
pub struct HueAdapter {
    app: Arc<AdapterApp>,
    session: watch::Receiver<Arc<Session>>,
    transport: BridgeTransport,
}

impl HueAdapter {
    /// Builds a validated [`HueAdapter`] and its underlying [`AdapterApp`].
    pub fn build(config: HueAdapterConfig) -> SdkResult<Self> {
        if config.application_key.trim().is_empty() {
            return Err(SdkError::Protocol(
                "hue application key must not be empty".to_string(),
            ));
        }
        if config.base_url.trim().is_empty() {
            return Err(SdkError::InvalidUrl(
                "hue bridge base_url must not be empty".to_string(),
            ));
        }
        if let Some(ref pin) = config.tls_spki_pin {
            let _ = crate::pairing::validate_spki_pin(pin)?;
        }
        let transport = parse_bridge_transport(
            &config.base_url,
            config.pinned_ca_pem.is_some() || config.tls_spki_pin.is_some(),
            config.allow_insecure_http,
        )?;

        let http = BridgeHttpClient::build(&config)?;

        let prefix = if config.owned_prefix.is_empty() {
            "/hue".to_string()
        } else {
            config.owned_prefix.clone()
        };
        let request_glob = format!("{prefix}/**");
        let path_store = config
            .state_dir
            .as_deref()
            .map(|dir| PathStore::new(dir, &config.adapter_name));
        let allocations = path_store.as_ref().and_then(|store| {
            store.load().inspect_err(|err| {
                tracing::warn!(error = %err, "Could not load persisted Hue path allocations; starting fresh");
            }).ok()
        }).unwrap_or_default();
        let (session_tx, session) = watch::channel(Arc::new(Session::new(allocations)));
        let shell = Arc::new(HueShell {
            session: session.clone(),
            http,
            base_url: config.base_url,
        });

        let mut builder = AdapterApp::builder(config.adapter_name.clone(), &prefix)?
            .egress_local_only(config.allowed_cidrs.clone());
        builder = match config.secret_mode {
            HueSecretMode::DirectLocal { handle } => builder.secret_direct_local(handle),
            HueSecretMode::Opaque { handle } => builder.secret_opaque(handle),
        };
        // Every schema is a shared standard definition; sensor readings are emitted only.
        builder = builder.register_schemas(payloads::hue_schemas()).emit_schemas([
            schemas::availability(),
            schemas::motion(),
            schemas::contact(),
            schemas::temperature(),
            schemas::illuminance(),
            schemas::battery(),
            schemas::button(),
            names::name(),
        ]);

        // Register switch@1 outbound Request handler.
        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<SwitchState, _, _>(
                &request_glob,
                move |req, desired| {
                    let input = HueInput::SwitchRequest {
                        path: req.path().to_string(),
                        on: desired.on,
                    };
                    handle_request(shell.clone(), req, input)
                },
            )?;
        }

        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_json(
                &request_glob,
                SchemaPattern::Exact(schemas::scene()),
                move |req| {
                    let input = HueInput::SceneRequest {
                        path: req.path().to_string(),
                        payload: req.payload().clone(),
                    };
                    handle_request(shell.clone(), req, input)
                },
            )?;
        }

        // Register brightness@1 outbound Request handler.
        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<BrightnessState, _, _>(
                &request_glob,
                move |req, desired| {
                    let input = HueInput::BrightnessRequest {
                        path: req.path().to_string(),
                        level: desired.level,
                    };
                    handle_request(shell.clone(), req, input)
                },
            )?;
        }

        // Register color_temp@1 outbound Request handler.
        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<ColorTempState, _, _>(
                &request_glob,
                move |req, desired| {
                    let input = HueInput::ColorTempRequest {
                        path: req.path().to_string(),
                        kelvin: desired.kelvin,
                        mireds: desired.mireds,
                    };
                    handle_request(shell.clone(), req, input)
                },
            )?;
        }

        // Register color@1 outbound Request handler.
        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request::<ColorRequest, _, _>(
                &request_glob,
                schemas::color(),
                move |req, desired| {
                    let input = HueInput::ColorRequest {
                        path: req.path().to_string(),
                        hue: desired.hue,
                        saturation: desired.saturation,
                        r: desired.r,
                        g: desired.g,
                        b: desired.b,
                    };
                    handle_request(shell.clone(), req, input)
                },
            )?;
        }

        // Register identify.request@1 outbound Request handler.
        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_json(
                &request_glob,
                SchemaPattern::Exact(schemas::identify_request()),
                move |req| {
                    let input = HueInput::IdentifyRequest {
                        path: req.path().to_string(),
                        payload: req.payload().clone(),
                    };
                    handle_request(shell.clone(), req, input)
                },
            )?;
        }

        // Subscribe first, then discover resources before applying live events.
        let sse =
            SseConfig::default().with_backoff(config.sse_initial_backoff, config.sse_max_backoff);
        let previous = session.clone();
        let app = builder
            .on_init(move |_| Session::handoff(previous.clone()))
            .on_run(move |rt| {
                run_hue_session(
                    rt,
                    shell.clone(),
                    session_tx.clone(),
                    prefix.clone(),
                    path_store.clone(),
                    sse.clone(),
                )
            })
            .build()?;

        Ok(Self {
            app: Arc::new(app),
            session,
            transport,
        })
    }

    /// How this adapter reaches its bridge, as decided when it was built.
    pub fn transport(&self) -> BridgeTransport {
        self.transport
    }

    /// Returns the underlying runnable [`AdapterApp`] for mounting on a supervisor or `TestHarness`.
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Waits until initial CLIP v2 discovery (`device`, `room`, `light`) has completed
    /// and mounted all discovered Things onto the Wrath Path tree.
    pub async fn wait_discovered(&self) -> SdkResult<()> {
        let mut rx = self.session.clone();
        loop {
            let current = rx.borrow_and_update().clone();
            if current.runner.ready() {
                return Ok(());
            }
            if let Some(inbox) = current.runner.inbox() {
                tokio::select! {
                    _ = inbox.closed() => return Err(disconnected()),
                    changed = rx.changed() => {
                        changed.map_err(|_| disconnected())?;
                        if matches!(rx.borrow().runner, RunnerState::Stopped) {
                            return Err(disconnected());
                        }
                    }
                }
            } else {
                rx.changed().await.map_err(|_| disconnected())?;
            }
        }
    }
}

fn schema_name(schema: HueSchema) -> SchemaName {
    match schema {
        HueSchema::Scene => schemas::scene(),
        HueSchema::Switch => schemas::switch(),
        HueSchema::Brightness => schemas::brightness(),
        HueSchema::ColorTemp => schemas::color_temp(),
        HueSchema::Color => schemas::color(),
        HueSchema::Availability => schemas::availability(),
        HueSchema::Motion => schemas::motion(),
        HueSchema::Contact => schemas::contact(),
        HueSchema::Temperature => schemas::temperature(),
        HueSchema::Illuminance => schemas::illuminance(),
        HueSchema::Battery => schemas::battery(),
        HueSchema::Button => schemas::button(),
        HueSchema::Name => names::name(),
        HueSchema::Identify => schemas::identify_request(),
    }
}

fn emit_fact(handle: &ThingHandle, path: &str, fact: &HueFact) {
    let outcome: SdkResult<()> = match fact {
        HueFact::Scene(state) => handle.emit_typed(state).map(|_| ()),
        HueFact::Switch(state) => handle.emit_typed(state).map(|_| ()),
        HueFact::Brightness(state) => handle.emit_typed(state).map(|_| ()),
        HueFact::ColorTemp(state) => handle.emit_typed(state).map(|_| ()),
        HueFact::Color(reading) => handle.emit_typed(reading).map(|_| ()),
        HueFact::Availability(reading) => handle.emit_typed(reading).map(|_| ()),
        HueFact::Motion(reading) => handle.emit_typed(reading).map(|_| ()),
        HueFact::Contact(reading) => handle.emit_typed(reading).map(|_| ()),
        HueFact::Temperature(reading) => handle
            .emit_typed(&TemperatureReading {
                celsius: reading.celsius,
                raw_value: None,
                unit: None,
            })
            .map(|_| ()),
        HueFact::Illuminance(reading) => handle.emit_typed(reading).map(|_| ()),
        HueFact::Battery(reading) => handle.emit_typed(reading).map(|_| ()),
        HueFact::Button(press) => handle.physical_control(press).map(|_| ()),
        HueFact::Name(display_name) => names::publish(handle, display_name),
        HueFact::Identify(_) => Ok(()),
    };
    if let Err(err) = outcome {
        tracing::warn!(path = %path, error = %err, "Could not publish a Hue change");
    }
}

fn confirm(req: &RequestContext, fact: &HueFact) -> SdkResult<HandlerResponse> {
    match fact {
        HueFact::Scene(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
            HandlerResponse::typed(state)
        }
        HueFact::Switch(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
            HandlerResponse::typed(state)
        }
        HueFact::Brightness(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
            HandlerResponse::typed(state)
        }
        HueFact::ColorTemp(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
            HandlerResponse::typed(state)
        }
        HueFact::Color(reading) => {
            let _ = req.emit_typed_fact_caused_by(reading);
            HandlerResponse::typed(reading)
        }
        HueFact::Identify(identify) => HandlerResponse::typed(identify),
        // Readings are never the answer to a request; the reducer only confirms commands.
        other => Err(SdkError::Protocol(format!(
            "hue reducer confirmed a request with a reading: {other:?}"
        ))),
    }
}

fn disconnected() -> SdkError {
    SdkError::Disconnected("Hue session stopped".to_string())
}

async fn submit(
    inbox: &Inbox,
    input: HueInput,
    expected_inventory: Option<usize>,
) -> SdkResult<Vec<HueEffect>> {
    let (reply, result) = oneshot::channel();
    inbox
        .send((input, expected_inventory, reply))
        .await
        .map_err(|_| disconnected())?;
    result.await.map_err(|_| disconnected())
}

/// Returns `true` when a bridge rejected a device-level identify request (4xx excluding auth
/// failures, or a CLIP v2 `errors` payload) so a light can retry with `alert.breathe`.
fn is_identify_bridge_rejection(err: &SdkError) -> bool {
    match err {
        SdkError::HttpStatus { status, .. } => {
            (400..500).contains(status) && !matches!(status, 401 | 403)
        }
        SdkError::Handler { code, .. } => code == "hue_bridge_error",
        _ => false,
    }
}

/// Keep mounting and facts in the owner's turn. A failed mount is forgotten
/// immediately, before the next request can be planned.
fn apply_projection(rt: &AdapterRuntime, reducer: &mut HueReducer, effects: &mut Vec<HueEffect>) {
    effects.retain(|effect| {
        match effect {
            HueEffect::MountThing { path, schemas } => {
                let accepted = schemas
                    .iter()
                    .copied()
                    .filter(|schema| schema.is_controllable())
                    .map(schema_name)
                    .collect::<Vec<SchemaName>>();
                let emitted = schemas
                    .iter()
                    .copied()
                    .filter(|schema| schema.is_emitted())
                    .map(schema_name)
                    .collect::<Vec<SchemaName>>();
                if let Err(err) = rt.mount_thing(path, emitted, accepted) {
                    tracing::warn!(
                        path = %path,
                        error = %err,
                        "Could not add a Hue device to the hub; skipping it"
                    );
                    // `Forget` never produces effects, so there is nothing further to perform.
                    reducer.reduce(HueInput::Forget { path: path.clone() });
                }
            }
            HueEffect::EmitFact { path, fact } => match rt.thing(path) {
                Some(handle) => emit_fact(&handle, path, fact),
                None => tracing::warn!(
                    path = %path,
                    "A Hue change has no device in the hub; skipping it"
                ),
            },
            _ => return true,
        }
        false
    });
}

impl HueShell {
    async fn put(
        &self,
        resource: HueResourceType,
        id: &str,
        update: &impl serde::Serialize,
        intent: UpdateIntent,
    ) -> SdkResult<()> {
        let url = format!(
            "{}/clip/v2/resource/{}/{id}",
            self.base_url,
            resource.as_path_segment()
        );
        let resp: ClipResponse<ClipResourceRef> = self.http.put_json(&url, update).await?;
        resource.check_update(resp, intent)
    }
}

/// Only the requesting handler performs PUTs. SSE and other requests keep
/// flowing while a bridge is slow, and a failed PUT cannot be confirmed.
async fn handle_request(
    shell: Arc<HueShell>,
    req: RequestContext,
    input: HueInput,
) -> SdkResult<HandlerResponse> {
    let inbox = shell.session.borrow().runner.inbox().cloned().ok_or_else(disconnected)?;
    let intent = input.update_intent();
    for effect in submit(&inbox, input, None).await? {
        let result = match effect {
            HueEffect::PutClip {
                resource_type,
                resource_id,
                update,
            } => shell.put(resource_type, &resource_id, &update, intent).await,
            HueEffect::PutDeviceIdentify {
                resource_id,
                update,
                fallback_light,
            } => match shell.put(HueResourceType::Device, &resource_id, &update, intent).await {
                Err(err) if is_identify_bridge_rejection(&err) => match fallback_light {
                    Some(fallback) => {
                        let (light_id, light_update) = *fallback;
                        shell.put(HueResourceType::Light, &light_id, &light_update, intent).await
                    }
                    None => Err(err),
                },
                result => result,
            },
            HueEffect::PutScene {
                resource_id,
                update,
            } => shell.put(HueResourceType::Scene, &resource_id, &update, intent).await,
            HueEffect::Confirmed { fact } => return confirm(&req, &fact),
            HueEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message))
            }
            HueEffect::MountThing { .. } | HueEffect::EmitFact { .. } => {
                return Err(SdkError::Protocol(
                    "unexpected Hue projection effect".into(),
                ));
            }
        };
        if let Err(err) = result {
            tracing::warn!(path = %req.path(), code = err.error_code(), "Hue command failed");
            return Err(err);
        }
    }
    Err(SdkError::Protocol(
        "hue request produced no confirmation".into(),
    ))
}

async fn run_hue_session(
    rt: AdapterRuntime,
    shell: Arc<HueShell>,
    session_tx: watch::Sender<Arc<Session>>,
    prefix: String,
    path_store: Option<PathStore>,
    sse: SseConfig,
) -> SdkResult<()> {
    let (inbox, mut inputs) = mpsc::channel(32);
    // A delayed first poll of a cancelled runner must never displace its successor.
    if !session_tx.send_if_modified(|current| {
        if rt.is_shutdown() || current.runner.inbox().is_some_and(|tx| !tx.is_closed()) {
            return false;
        }
        Arc::make_mut(current).runner = RunnerState::Starting { inbox: inbox.clone() };
        true
    }) {
        return Err(disconnected());
    }
    let _lease = RunnerLease { tx: &session_tx, inbox: &inbox };
    let mut session = session_tx.borrow().as_ref().clone();
    let allocations = session.persistence.allocations();
    let mut reducer = if allocations.paths.is_empty() {
        HueReducer::new(prefix)
    } else {
        HueReducer::with_allocations(prefix, allocations.clone())
    };

    // Poll bridge I/O alongside the inbox. Each frame awaits its turn before
    // the stream advances, and dropping this runner cancels both halves.
    let bridge = async {
        let url = format!("{}/eventstream/clip/v2", shell.base_url);
        // Both HTTP backends report success after the SSE response headers arrive.
        // Hold the first frame until discovery finishes, letting the stream apply
        // backpressure to later frames instead of growing an unbounded event queue.
        let (opened, mut connected) = watch::channel(false);
        let (ready, discovered) = watch::channel(false);
        let report = rt.connection_report();
        let cfg = sse.with_connection_report(Arc::new(move |status| {
            if status.is_ok() {
                opened.send_replace(true);
            }
            report(status);
        }));
        let inbox = &inbox;
        let stream = shell.http.stream_sse(&url, cfg, rt.shutdown(), |ev| {
            let mut gate = discovered.clone();
            async move {
                gate.wait_for(|done| *done).await.map_err(|_| disconnected())?;
                match pure_codec::decode_sse_frame(&ev.data) {
                    Ok(containers) => {
                        submit(inbox, HueInput::SseFrame { containers }, None).await?;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "ignoring unparseable Hue CLIP v2 SSE frame")
                    }
                }
                Ok(())
            }
        });
        let discover = async {
            connected
                .wait_for(|open| *open)
                .await
                .map_err(|_| disconnected())?;
            rt.track(discover_initial_resources(&shell, inbox).await)?;
            ready.send_replace(true);
            Ok::<(), SdkError>(())
        };
        tokio::try_join!(stream, discover)?;
        Ok(())
    };
    tokio::pin!(bridge);
    let mut shutdown = rt.shutdown();
    loop {
        let (input, expected_inventory, reply) = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => return Ok(()),
            result = &mut bridge => return result,
            Some(msg) = inputs.recv() => msg,
        };
        let revision = reducer.allocations_revision();
        let next_runner = session.runner.after_projection(&input);
        let mut effects = reducer.reduce(input);
        let changed = (reducer.allocations_revision() != revision)
            .then(|| reducer.export_allocations());
        let mut publish = session.persistence.update(changed, path_store.as_ref());
        if !rt.is_shutdown() {
            apply_projection(&rt, &mut reducer, &mut effects);
            if expected_inventory.is_some_and(|n| reducer.state().inventory_len() == n) {
                rt.inventory_complete();
            }
            if let Some(runner) = next_runner {
                session.runner = runner;
                publish = true;
            }
        }
        if publish {
            session.publish(&session_tx, &inbox);
        }
        let _ = reply.send(effects);
    }
}

async fn discover_initial_resources(shell: &HueShell, inbox: &Inbox) -> SdkResult<()> {
    let devices_url = format!("{}/clip/v2/resource/device", shell.base_url);
    let rooms_url = format!("{}/clip/v2/resource/room", shell.base_url);
    let lights_url = format!("{}/clip/v2/resource/light", shell.base_url);

    let (devices_resp, rooms_resp, lights_resp) = tokio::try_join!(
        shell
            .http
            .get_json::<ClipResponse<ClipDevice>>(&devices_url),
        shell.http.get_json::<ClipResponse<ClipRoom>>(&rooms_url),
        shell.http.get_json::<ClipResponse<ClipLight>>(&lights_url),
    )?;

    let devices = devices_resp.into_data()?;
    let rooms = rooms_resp.into_data()?;
    let lights = lights_resp.into_data()?;
    let mut expected = devices.len() + rooms.len() + lights.len();
    let mut complete = true;

    submit(
        inbox,
        HueInput::Discovered {
            devices,
            rooms,
            lights,
        },
        None,
    )
    .await?;

    // Sensors, buttons and scenes are best effort: a bridge without one of these collections
    // (older firmware, or simply no sensors) must not stop its lights from working.
    let mut resources: Vec<ClipEventItem> = Vec::new();
    for collection in pure_codec::SERVICE_COLLECTIONS {
        let url = format!("{}/clip/v2/resource/{collection}", shell.base_url);
        match shell
            .http
            .get_json::<ClipResponse<ClipEventItem>>(&url)
            .await
            .and_then(ClipResponse::into_data)
        {
            Ok(items) => {
                complete &= pure_codec::complete_collection(collection, &items);
                // Grouped lights supply readings for groups, without their own mount.
                if collection != HueResourceType::GroupedLight.as_path_segment() {
                    expected += items.len();
                }
                resources.extend(items);
            }
            Err(err) => {
                complete = false;
                tracing::warn!(
                    collection = %collection,
                    error = %err,
                    "Could not read this kind of Hue resource; skipping it"
                );
            }
        }
    }
    let services = HueInput::DiscoveredServices { resources };
    submit(inbox, services, complete.then_some(expected)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_adapter_sdk::wrath_core::{Adapter, EgressRule, SandboxCapability, SecretMode};

    #[test]
    fn discovery_requires_both_projections_and_a_live_runner() {
        let (inbox, inputs) = mpsc::channel(1);
        let devices = HueInput::Discovered {
            devices: Vec::new(),
            rooms: Vec::new(),
            lights: Vec::new(),
        };
        let services = HueInput::DiscoveredServices { resources: Vec::new() };
        let starting = RunnerState::Starting { inbox: inbox.clone() };
        assert!(starting.after_projection(&services).is_none());
        let running = starting.after_projection(&devices).unwrap();
        assert!(!running.ready());
        let ready = running.after_projection(&services).unwrap();
        assert!(ready.ready());
        let mut session = Session::new(PathAllocations::default());
        session.runner = ready;
        let (tx, rx) = watch::channel(Arc::new(session));
        let lease = RunnerLease { tx: &tx, inbox: &inbox };
        drop(inputs);
        assert!(!rx.borrow().runner.ready());
        drop(lease);
        assert!(matches!(rx.borrow().runner, RunnerState::Stopped));
    }

    #[test]
    fn failed_save_retries_the_same_allocations_until_success() {
        let dir = std::env::temp_dir().join(format!("wrath-hue-retry-{}", std::process::id()));
        std::fs::write(&dir, b"blocks directory creation").unwrap();
        let store = PathStore::new(&dir, "retry");
        let mut persistence = Session::new(PathAllocations::default()).persistence;
        let mut paths = PathAllocations::default();
        paths.paths.insert("light/a".into(), "/hue/lights/a".into());
        assert!(persistence.update(Some(paths.clone()), Some(&store)));
        assert!(!persistence.update(None, Some(&store)));
        assert!(matches!(persistence, PersistenceState::Dirty { .. }));
        assert_eq!(persistence.allocations(), &paths);
        std::fs::remove_file(&dir).unwrap();
        assert!(persistence.update(None, Some(&store)));
        assert!(matches!(persistence, PersistenceState::Clean { .. }));
        assert_eq!(store.load().unwrap(), paths);
        assert!(!persistence.update(None, Some(&store)));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn restart_waits_for_the_old_save_and_rejects_late_publication() {
        let dir = std::env::temp_dir().join(format!("wrath-hue-handoff-{}", std::process::id()));
        let store = PathStore::new(&dir, "handoff");
        let (old, inputs) = mpsc::channel(1);
        let mut session = Session::new(PathAllocations::default());
        session.runner = RunnerState::Starting { inbox: old.clone() };
        let (tx, rx) = watch::channel(Arc::new(session.clone()));
        let mut paths = PathAllocations::default();
        paths.paths.insert("light/a".into(), "/hue/lights/a".into());
        session.persistence.update(Some(paths), None);
        let (release, gate) = oneshot::channel();
        let save = async {
            gate.await.unwrap();
            store.save(session.persistence.allocations()).unwrap();
            session.publish(&tx, &old);
            drop(inputs);
        };
        let restart = async {
            let handoff = Session::handoff(rx.clone());
            tokio::pin!(handoff);
            assert!(futures_util::poll!(&mut handoff).is_pending());
            release.send(()).unwrap();
            handoff.await.unwrap();
            assert_eq!(rx.borrow().persistence.allocations(), &store.load().unwrap());
            let (new, _inputs) = mpsc::channel(1);
            tx.send_modify(|s| {
                Arc::make_mut(s).runner = RunnerState::Starting { inbox: new.clone() };
            });
            session.publish(&tx, &old);
            assert!(rx.borrow().runner.owns(&new));
        };
        tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(save, restart); }).await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_debug_redacts_application_key() {
        let cfg = HueAdapterConfig::new("https://127.0.0.1:8443", "super-secret-hue-key");
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super-secret-hue-key"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn manifest_declares_local_egress_and_secret_modes() {
        let direct =
            HueAdapter::build(HueAdapterConfig::new("https://127.0.0.1:8443", "local-key"))
                .unwrap();
        let direct_app = direct.app();
        let manifest = direct_app.manifest();
        assert!(manifest
            .sandbox
            .iter()
            .any(|c| matches!(c, SandboxCapability::Egress(EgressRule::LocalOnly { .. }))));
        assert!(manifest.sandbox.iter().any(|c| matches!(
            c,
            SandboxCapability::Secret(SecretMode::DirectLocalOnly { handle })
                if handle == "hue_application_key"
        )));

        let opaque = HueAdapter::build(
            HueAdapterConfig::new("https://127.0.0.1:8443", "local-key").with_secret_mode(
                HueSecretMode::Opaque {
                    handle: "vault://hue/bridge-key".to_string(),
                },
            ),
        )
        .unwrap();
        assert!(opaque.app().manifest().sandbox.iter().any(|c| matches!(
            c,
            SandboxCapability::Secret(SecretMode::OpaqueHandle { handle })
                if handle == "vault://hue/bridge-key"
        )));
    }

    #[test]
    fn rejects_empty_key_invalid_pinned_ca_and_public_cidr() {
        assert!(HueAdapter::build(HueAdapterConfig::new("https://127.0.0.1", "  ")).is_err());
        let bad_ca = HueAdapter::build(
            HueAdapterConfig::new("https://127.0.0.1", "valid-key")
                .with_pinned_ca_pem(b"not-a-valid-pem".to_vec()),
        );
        assert!(matches!(bad_ca, Err(SdkError::Tls(_))));

        // Exfiltration Triangle / LocalOnly gate: public CIDR with DirectLocalOnly secret fails manifest validation.
        let public_cidr = HueAdapter::build(
            HueAdapterConfig::new("https://127.0.0.1", "valid-key")
                .with_allowed_cidrs(["0.0.0.0/0"]),
        );
        assert!(matches!(public_cidr, Err(SdkError::Manifest(_))));

        let bad_pin = HueAdapter::build(
            HueAdapterConfig::new("https://192.168.1.10", "valid-key")
                .with_tls_spki_pin("not-a-pin"),
        );
        assert!(matches!(bad_pin, Err(SdkError::Tls(_))));

        let valid_pin = format!(
            "sha256/{}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0x42u8; 32])
        );
        let http_with_pin = HueAdapter::build(
            HueAdapterConfig::new("http://192.168.1.10", "valid-key")
                .with_tls_spki_pin(valid_pin.clone()),
        );
        assert!(matches!(http_with_pin, Err(SdkError::Tls(_))));

        let pin_with_bad_ca = HueAdapter::build(
            HueAdapterConfig::new("https://192.168.1.10", "valid-key")
                .with_tls_spki_pin(valid_pin)
                .with_pinned_ca_pem(b"not-a-valid-pem".to_vec()),
        );
        assert!(matches!(pin_with_bad_ca, Err(SdkError::Tls(_))));
    }
}
