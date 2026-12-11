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

use parking_lot::{Mutex, RwLock};
use tokio::sync::watch;
use totem_adapter_sdk::names;
use totem_adapter_sdk::schemas::{
    self, BrightnessState, ColorTempState, SwitchState, TemperatureReading,
};
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult, SseConfig,
    SseEvent, ThingHandle,
};
use totem_adapter_sdk::totem_core::{SchemaName, SchemaPattern};

use crate::bridge_http::BridgeHttpClient;
use crate::clip::{ClipDevice, ClipEventItem, ClipLight, ClipResourceRef, ClipResponse, ClipRoom};
use crate::path_store::PathStore;
use crate::payloads::{self, ColorRequest};
use crate::pure_codec;
use crate::pure_codec::{
    HueEffect, HueFact, HueInput, HueReducer, HueResourceType, HueSchema, PathAllocations,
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

/// Shared effect state: the pure reducer plus the transport it drives.
///
/// The reducer owns every piece of Hue topology and projection state; this holds only the
/// HTTP client and the bridge base URL. A mounted Thing is looked up through the runtime, so
/// there is no second index of paths that could drift from the reducer's view.
struct HueShell {
    reducer: Arc<RwLock<HueReducer>>,
    http: BridgeHttpClient,
    base_url: String,
    path_store: Option<PathStore>,
    saved_revision: Mutex<u64>,
}

/// Configured Philips Hue CLIP v2 Adapter wrapping a runnable [`AdapterApp`].
pub struct HueAdapter {
    app: Arc<AdapterApp>,
    discovered_rx: watch::Receiver<bool>,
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
        let (reducer, path_store) = match config.state_dir.as_deref() {
            Some(dir) => {
                let store = PathStore::new(dir, &config.adapter_name);
                let loaded = match store.load() {
                    Ok(allocations) => allocations,
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "Could not load persisted Hue path allocations; starting fresh"
                        );
                        PathAllocations::default()
                    }
                };
                (HueReducer::with_allocations(prefix.clone(), loaded), Some(store))
            }
            None => (HueReducer::new(prefix.clone()), None),
        };
        let initial_revision = reducer.allocations_revision();
        let shell = Arc::new(HueShell {
            reducer: Arc::new(RwLock::new(reducer)),
            http,
            base_url: config.base_url.clone(),
            path_store,
            saved_revision: Mutex::new(initial_revision),
        });
        let (discovered_tx, discovered_rx) = watch::channel(false);

        let mut builder = AdapterApp::builder(config.adapter_name.clone(), &prefix)?
            .egress_local_only(config.allowed_cidrs.clone());
        builder = match config.secret_mode {
            HueSecretMode::DirectLocal { handle } => builder.secret_direct_local(handle),
            HueSecretMode::Opaque { handle } => builder.secret_opaque(handle),
        };
        // Every schema is a shared standard definition; sensor readings are emitted only.
        builder = builder.register_schemas(payloads::hue_schemas()).emit_schemas([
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
                    let shell = Arc::clone(&shell);
                    async move { handle_switch_request(req, desired, &shell).await }
                },
            )?;
        }

        // Register brightness@1 outbound Request handler.
        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<BrightnessState, _, _>(
                &request_glob,
                move |req, desired| {
                    let shell = Arc::clone(&shell);
                    async move { handle_brightness_request(req, desired, &shell).await }
                },
            )?;
        }

        // Register color_temp@1 outbound Request handler.
        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<ColorTempState, _, _>(
                &request_glob,
                move |req, desired| {
                    let shell = Arc::clone(&shell);
                    async move { handle_color_temp_request(req, desired, &shell).await }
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
                    let shell = Arc::clone(&shell);
                    async move { handle_color_request(req, desired, &shell).await }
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
                    let shell = Arc::clone(&shell);
                    async move { handle_identify_request(req, &shell).await }
                },
            )?;
        }

        // Background task: discover initial resources, emit initial Facts, then stream live SSE.
        let sse_initial = config.sse_initial_backoff;
        let sse_max = config.sse_max_backoff;
        let app = builder
            .on_run(move |rt| {
                let shell = Arc::clone(&shell);
                let discovered_tx = discovered_tx.clone();
                async move { run_hue_session(rt, shell, discovered_tx, sse_initial, sse_max).await }
            })
            .build()?;

        Ok(Self {
            app: Arc::new(app),
            discovered_rx,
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
    /// and mounted all discovered Things onto the Totem Path tree.
    pub async fn wait_discovered(&self) -> SdkResult<()> {
        let mut rx = self.discovered_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Disconnected(
                    "hue adapter stopped before completing initial discovery".to_string(),
                ));
            }
        }
    }
}

fn schema_name(schema: HueSchema) -> SchemaName {
    match schema {
        HueSchema::Switch => schemas::switch(),
        HueSchema::Brightness => schemas::brightness(),
        HueSchema::ColorTemp => schemas::color_temp(),
        HueSchema::Color => schemas::color(),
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
        HueFact::Switch(state) => handle.emit_typed(state).map(|_| ()),
        HueFact::Brightness(state) => handle.emit_typed(state).map(|_| ()),
        HueFact::ColorTemp(state) => handle.emit_typed(state).map(|_| ()),
        HueFact::Color(reading) => handle.emit_typed(reading).map(|_| ()),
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
        HueFact::Button(press) => handle.emit_typed(press).map(|_| ()),
        HueFact::Name(display_name) => names::publish(handle, display_name),
        HueFact::Identify(_) => Ok(()),
    };
    if let Err(err) = outcome {
        tracing::warn!(path = %path, error = %err, "Could not publish a Hue change");
    }
}

fn confirm(req: &RequestContext, fact: &HueFact) -> SdkResult<HandlerResponse> {
    match fact {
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

async fn put_clip_update(
    http: &BridgeHttpClient,
    base_url: &str,
    resource_type: HueResourceType,
    resource_id: &str,
    update: &crate::clip::ClipLightUpdate,
) -> SdkResult<()> {
    let url = format!(
        "{base_url}/clip/v2/resource/{}/{resource_id}",
        resource_type.as_path_segment()
    );
    let resp: ClipResponse<ClipResourceRef> = http.put_json(&url, update).await?;
    let _ = resp.into_data()?;
    Ok(())
}

async fn put_device_identify(
    http: &BridgeHttpClient,
    base_url: &str,
    resource_id: &str,
    update: &crate::clip::ClipDeviceIdentifyUpdate,
) -> SdkResult<()> {
    let url = format!(
        "{base_url}/clip/v2/resource/{}/{resource_id}",
        HueResourceType::Device.as_path_segment()
    );
    let resp: ClipResponse<ClipResourceRef> = http.put_json(&url, update).await?;
    let _ = resp.into_data()?;
    Ok(())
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

async fn put_scene_recall(
    http: &BridgeHttpClient,
    base_url: &str,
    resource_id: &str,
    update: &crate::clip::ClipSceneUpdate,
) -> SdkResult<()> {
    let url = format!(
        "{base_url}/clip/v2/resource/{}/{resource_id}",
        HueResourceType::Scene.as_path_segment()
    );
    let resp: ClipResponse<ClipResourceRef> = http.put_json(&url, update).await?;
    let _ = resp.into_data()?;
    Ok(())
}

/// Performs one reducer step's effects in order.
///
/// No lock is held across any of this: the caller has already dropped the reducer guard.
///
/// One failed mount is isolated: it is logged, the reducer is told to forget that path so it
/// stops believing the resource is mounted, and the rest of the batch still runs. A failed
/// `PUT` or a rejection still aborts the batch, because a failed command must never be
/// confirmed to the caller.
async fn apply_effects(
    shell: &HueShell,
    rt: &AdapterRuntime,
    req: Option<&RequestContext>,
    effects: Vec<HueEffect>,
) -> SdkResult<Option<HandlerResponse>> {
    for effect in effects {
        match effect {
            HueEffect::MountThing { path, schemas } => {
                let accepted = schemas
                    .iter()
                    .copied()
                    .filter(|schema| schema.is_controllable())
                    .map(schema_name)
                    .collect::<Vec<SchemaName>>();
                let emitted = schemas
                    .into_iter()
                    .filter(|schema| schema.is_emitted())
                    .map(schema_name)
                    .collect::<Vec<SchemaName>>();
                if let Err(err) = rt.mount_thing(&path, emitted, accepted) {
                    tracing::warn!(
                        path = %path,
                        error = %err,
                        "Could not add a Hue device to the hub; skipping it"
                    );
                    // `Forget` never produces effects, so there is nothing further to perform.
                    let _ = reduce_input(shell, HueInput::Forget { path });
                    continue;
                }
            }
            HueEffect::EmitFact { path, fact } => match rt.thing(&path) {
                Some(handle) => emit_fact(&handle, &path, &fact),
                None => tracing::warn!(
                    path = %path,
                    "A Hue change has no device in the hub; skipping it"
                ),
            },
            HueEffect::PutClip {
                resource_type,
                resource_id,
                update,
            } => {
                put_clip_update(
                    &shell.http,
                    &shell.base_url,
                    resource_type,
                    &resource_id,
                    &update,
                )
                .await?;
            }
            HueEffect::PutDeviceIdentify {
                resource_id,
                update,
                fallback_light,
            } => {
                if let Err(err) =
                    put_device_identify(&shell.http, &shell.base_url, &resource_id, &update).await
                {
                    match fallback_light {
                        Some(fallback) if is_identify_bridge_rejection(&err) => {
                            let (light_id, light_update) = *fallback;
                            tracing::info!(
                                device_id = %resource_id,
                                light_id = %light_id,
                                error = %err,
                                "Hue bridge rejected device identify; falling back to light alert"
                            );
                            put_clip_update(
                                &shell.http,
                                &shell.base_url,
                                HueResourceType::Light,
                                &light_id,
                                &light_update,
                            )
                            .await?;
                        }
                        _ => return Err(err),
                    }
                }
            }
            HueEffect::PutScene {
                resource_id,
                update,
            } => {
                put_scene_recall(&shell.http, &shell.base_url, &resource_id, &update).await?;
            }
            HueEffect::Confirmed { fact } => {
                let Some(req) = req else {
                    tracing::warn!("The Hue bridge confirmed a change no one asked for");
                    continue;
                };
                return Ok(Some(confirm(req, &fact)?));
            }
            HueEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
        }
    }
    Ok(None)
}

fn reduce_input(shell: &HueShell, input: HueInput) -> Vec<HueEffect> {
    let (effects, snapshot) = {
        let mut reducer = shell.reducer.write();
        let effects = reducer.reduce(input);
        let snapshot = shell
            .path_store
            .as_ref()
            .map(|_| (reducer.allocations_revision(), reducer.export_allocations()));
        (effects, snapshot)
    };
    if let (Some(store), Some((rev, allocations))) = (shell.path_store.as_ref(), snapshot) {
        let mut saved = shell.saved_revision.lock();
        if rev > *saved {
            match store.save(&allocations) {
                Ok(()) => *saved = rev,
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "Could not persist Hue path allocations to disk"
                    );
                }
            }
        }
    }
    effects
}

async fn run_hue_session(
    rt: AdapterRuntime,
    shell: Arc<HueShell>,
    discovered_tx: watch::Sender<bool>,
    sse_initial_backoff: Duration,
    sse_max_backoff: Duration,
) -> SdkResult<()> {
    rt.track(discover_initial_resources(&rt, &shell).await)?;
    let _ = discovered_tx.send(true);

    let sse_url = format!("{}/eventstream/clip/v2", shell.base_url);
    let sse_cfg = SseConfig::default()
        .with_backoff(sse_initial_backoff, sse_max_backoff)
        .with_connection_report(rt.connection_report());
    let shutdown = rt.shutdown();
    let sse_rt = rt.clone();
    let sse_shell = Arc::clone(&shell);
    shell
        .http
        .stream_sse(&sse_url, sse_cfg, shutdown, move |ev| {
            let rt = sse_rt.clone();
            let shell = Arc::clone(&sse_shell);
            async move {
                process_sse_event(&rt, &shell, ev).await;
                Ok(())
            }
        })
        .await
}

async fn discover_initial_resources(rt: &AdapterRuntime, shell: &HueShell) -> SdkResult<()> {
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

    let effects = reduce_input(
        shell,
        HueInput::Discovered {
            devices,
            rooms,
            lights,
        },
    );
    let _ = apply_effects(shell, rt, None, effects).await?;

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
            Ok(items) => resources.extend(items),
            Err(err) => tracing::warn!(
                collection = %collection,
                error = %err,
                "Could not read this kind of Hue resource; skipping it"
            ),
        }
    }
    let effects = reduce_input(shell, HueInput::DiscoveredServices { resources });
    let _ = apply_effects(shell, rt, None, effects).await?;
    Ok(())
}

async fn process_sse_event(rt: &AdapterRuntime, shell: &HueShell, ev: SseEvent) {
    let containers = match pure_codec::decode_sse_frame(&ev.data) {
        Ok(list) => list,
        Err(err) => {
            tracing::warn!(error = %err, "ignoring unparseable Hue CLIP v2 SSE frame");
            return;
        }
    };

    let effects = reduce_input(shell, HueInput::SseFrame { containers });
    if let Err(err) = apply_effects(shell, rt, None, effects).await {
        tracing::warn!(error = %err, "failed to apply Hue CLIP v2 SSE effects");
    }
}

async fn handle_switch_request(
    req: RequestContext,
    desired: SwitchState,
    shell: &HueShell,
) -> SdkResult<HandlerResponse> {
    let effects = reduce_input(
        shell,
        HueInput::SwitchRequest {
            path: req.path().as_str().to_string(),
            on: desired.on,
        },
    );
    match apply_effects(shell, &req.runtime, Some(&req), effects).await? {
        Some(response) => Ok(response),
        None => Err(SdkError::Protocol(
            "hue switch request produced no confirmation".to_string(),
        )),
    }
}

async fn handle_brightness_request(
    req: RequestContext,
    desired: BrightnessState,
    shell: &HueShell,
) -> SdkResult<HandlerResponse> {
    let effects = reduce_input(
        shell,
        HueInput::BrightnessRequest {
            path: req.path().as_str().to_string(),
            level: desired.level,
        },
    );
    match apply_effects(shell, &req.runtime, Some(&req), effects).await? {
        Some(response) => Ok(response),
        None => Err(SdkError::Protocol(
            "hue brightness request produced no confirmation".to_string(),
        )),
    }
}

async fn handle_color_temp_request(
    req: RequestContext,
    desired: ColorTempState,
    shell: &HueShell,
) -> SdkResult<HandlerResponse> {
    let effects = reduce_input(
        shell,
        HueInput::ColorTempRequest {
            path: req.path().as_str().to_string(),
            kelvin: desired.kelvin,
            mireds: desired.mireds,
        },
    );
    match apply_effects(shell, &req.runtime, Some(&req), effects).await? {
        Some(response) => Ok(response),
        None => Err(SdkError::Protocol(
            "hue color_temp request produced no confirmation".to_string(),
        )),
    }
}

async fn handle_color_request(
    req: RequestContext,
    desired: ColorRequest,
    shell: &HueShell,
) -> SdkResult<HandlerResponse> {
    let effects = reduce_input(
        shell,
        HueInput::ColorRequest {
            path: req.path().as_str().to_string(),
            hue: desired.hue,
            saturation: desired.saturation,
            r: desired.r,
            g: desired.g,
            b: desired.b,
        },
    );
    match apply_effects(shell, &req.runtime, Some(&req), effects).await? {
        Some(response) => Ok(response),
        None => Err(SdkError::Protocol(
            "hue color request produced no confirmation".to_string(),
        )),
    }
}

async fn handle_identify_request(
    req: RequestContext,
    shell: &HueShell,
) -> SdkResult<HandlerResponse> {
    let effects = reduce_input(
        shell,
        HueInput::IdentifyRequest {
            path: req.path().as_str().to_string(),
            payload: req.payload().clone(),
        },
    );
    match apply_effects(shell, &req.runtime, Some(&req), effects).await? {
        Some(response) => Ok(response),
        None => Err(SdkError::Protocol(
            "hue identify request produced no confirmation".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_sdk::totem_core::{Adapter, EgressRule, SandboxCapability, SecretMode};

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
