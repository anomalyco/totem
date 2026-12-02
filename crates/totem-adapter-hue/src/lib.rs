//! `totem-adapter-hue`: Clean-room Philips Hue CLIP v2 local HTTPS/SSE Adapter for Totem.
//!
//! Built directly on [`totem_adapter_sdk`] (`AdapterApp`, `ThingHandle`, `HttpClient`,
//! standard `switch@1` / `brightness@1` / `color_temp@1` schemas) strictly over
//! `totem-core`'s public Adapter API.
//!
//! # Capabilities
//! - Initial resource discovery via `GET /clip/v2/resource/{device,room,light}`
//!   authenticated with `hue-application-key` (declared as a local-only or opaque secret).
//! - Nested Thing mounting: rooms mount at `<prefix>/rooms/<room>` with member lights
//!   nested at `<prefix>/rooms/<room>/<light>`, and unassigned lights at `<prefix>/lights/<light>`.
//! - Live push updates via `GET /eventstream/clip/v2` (`text/event-stream`), converting
//!   CLIP v2 `update`, `add`, and `delete` frames into normalized `switch@1`, `brightness@1`,
//!   and `color_temp@1` Fact Events.
//! - Bidirectional outbound control handling `switch@1`, `brightness@1`, and `color_temp@1`
//!   Requests via `PUT /clip/v2/resource/light/<id>` (and `grouped_light/<id>` for rooms),
//!   emitting causally linked Facts and correlated Responses.
//! - Link-button pairing (`POST /api`) that polls the local bridge under a hard deadline,
//!   honours shutdown, and returns [`HueCredentials`] whose `Debug` output redacts both keys.

pub mod clip;
pub mod pairing;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use tokio::sync::watch;
use totem_adapter_sdk::schemas::{
    self, BrightnessState, ColorTempState, SwitchState,
};
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, EgressPolicy, HandlerResponse, HttpClient, HttpClientConfig,
    RequestContext, SdkError, SdkResult, SseConfig, SseEvent, ThingHandle,
};
use totem_core::SchemaName;

use crate::clip::{
    color_temp_to_mirek, extract_state_facts, hue_brightness_to_level, level_to_hue_brightness,
    short_id_suffix, slugify_segment, ClipColorTemperature, ClipDevice, ClipDimming,
    ClipEventContainer, ClipLight, ClipLightUpdate, ClipMirekSchema, ClipOn, ClipResourceRef,
    ClipResponse, ClipRoom,
};

pub use crate::pairing::{
    pair_hue_bridge, pair_hue_bridge_with_shutdown, HueCredentials, HuePairingConfig,
    DEFAULT_PAIRING_DEVICETYPE, DEFAULT_PAIRING_POLL_INTERVAL, DEFAULT_PAIRING_TIMEOUT,
    HUE_ERR_LINK_BUTTON_NOT_PRESSED, MIN_PAIRING_POLL_INTERVAL,
};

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
    pub sse_initial_backoff: Duration,
    pub sse_max_backoff: Duration,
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
            allowed_cidrs: DEFAULT_LOCAL_CIDRS.iter().map(|s| (*s).to_string()).collect(),
            pinned_ca_pem: None,
            sse_initial_backoff: Duration::from_millis(100),
            sse_max_backoff: Duration::from_secs(30),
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

    pub fn with_sse_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.sse_initial_backoff = initial;
        self.sse_max_backoff = max;
        self
    }
}

/// Configured Philips Hue CLIP v2 Adapter wrapping a runnable [`AdapterApp`].
pub struct HueAdapter {
    app: Arc<AdapterApp>,
    discovered_rx: watch::Receiver<bool>,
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

        let mut http_cfg = HttpClientConfig::new(EgressPolicy::local_only(
            config.allowed_cidrs.clone(),
        ))
        .default_header(HUE_APP_KEY_HEADER, &config.application_key)?;
        if let Some(ref pem) = config.pinned_ca_pem {
            let pem_str = std::str::from_utf8(pem)
                .map_err(|e| SdkError::Tls(format!("pinned CA PEM must be valid UTF-8: {e}")))?;
            if !pem_str.contains("-----BEGIN CERTIFICATE-----") {
                return Err(SdkError::Tls(
                    "pinned CA PEM is missing a CERTIFICATE block".to_string(),
                ));
            }
            http_cfg = http_cfg.pin_local_ca_pem(pem.clone())?;
        }
        let http = HttpClient::new(http_cfg)?;

        let prefix = if config.owned_prefix.is_empty() {
            "/hue".to_string()
        } else {
            config.owned_prefix.clone()
        };
        let request_glob = format!("{prefix}/**");
        let base_url = Arc::new(config.base_url.clone());
        let registry = Arc::new(RwLock::new(HueRegistry::new(prefix.clone())));
        let (discovered_tx, discovered_rx) = watch::channel(false);

        let mut builder = AdapterApp::builder(config.adapter_name.clone(), &prefix)?
            .egress_local_only(config.allowed_cidrs.clone());
        builder = match config.secret_mode {
            HueSecretMode::DirectLocal { handle } => builder.secret_direct_local(handle),
            HueSecretMode::Opaque { handle } => builder.secret_opaque(handle),
        };

        // Register switch@1 outbound Request handler.
        {
            let http = http.clone();
            let base_url = Arc::clone(&base_url);
            let registry = Arc::clone(&registry);
            builder = builder.on_request_typed::<SwitchState, _, _>(
                &request_glob,
                move |req, desired| {
                    let http = http.clone();
                    let base_url = Arc::clone(&base_url);
                    let registry = Arc::clone(&registry);
                    async move { handle_switch_request(req, desired, &http, &base_url, &registry).await }
                },
            )?;
        }

        // Register brightness@1 outbound Request handler.
        {
            let http = http.clone();
            let base_url = Arc::clone(&base_url);
            let registry = Arc::clone(&registry);
            builder = builder.on_request_typed::<BrightnessState, _, _>(
                &request_glob,
                move |req, desired| {
                    let http = http.clone();
                    let base_url = Arc::clone(&base_url);
                    let registry = Arc::clone(&registry);
                    async move {
                        handle_brightness_request(req, desired, &http, &base_url, &registry).await
                    }
                },
            )?;
        }

        // Register color_temp@1 outbound Request handler.
        {
            let http = http.clone();
            let base_url = Arc::clone(&base_url);
            let registry = Arc::clone(&registry);
            builder = builder.on_request_typed::<ColorTempState, _, _>(
                &request_glob,
                move |req, desired| {
                    let http = http.clone();
                    let base_url = Arc::clone(&base_url);
                    let registry = Arc::clone(&registry);
                    async move {
                        handle_color_temp_request(req, desired, &http, &base_url, &registry).await
                    }
                },
            )?;
        }

        // Background task: discover initial resources, emit initial Facts, then stream live SSE.
        let sse_initial = config.sse_initial_backoff;
        let sse_max = config.sse_max_backoff;
        let app = builder
            .on_run(move |rt| {
                let http = http.clone();
                let base_url = Arc::clone(&base_url);
                let registry = Arc::clone(&registry);
                let discovered_tx = discovered_tx.clone();
                async move {
                    run_hue_session(rt, http, &base_url, registry, discovered_tx, sse_initial, sse_max)
                        .await
                }
            })
            .build()?;

        Ok(Self {
            app: Arc::new(app),
            discovered_rx,
        })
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

#[derive(Debug, Clone)]
struct MountedLight {
    id: String,
    handle: ThingHandle,
    room_id: Option<String>,
    dimmable: bool,
    color_temp_bounds: Option<ClipMirekSchema>,
}

#[derive(Debug, Clone)]
struct MountedRoom {
    handle: ThingHandle,
    path: String,
    grouped_light_id: Option<String>,
}

#[derive(Debug, Clone)]
enum ControlTarget {
    Light(String),
    Room(String),
}

struct HueRegistry {
    owned_prefix: String,
    devices: HashMap<String, ClipDevice>,
    device_to_room: HashMap<String, String>,
    rooms: HashMap<String, MountedRoom>,
    lights: HashMap<String, MountedLight>,
    grouped_light_to_room: HashMap<String, String>,
    targets_by_path: HashMap<String, ControlTarget>,
    used_paths: HashSet<String>,
}

impl HueRegistry {
    fn new(owned_prefix: String) -> Self {
        Self {
            owned_prefix,
            devices: HashMap::new(),
            device_to_room: HashMap::new(),
            rooms: HashMap::new(),
            lights: HashMap::new(),
            grouped_light_to_room: HashMap::new(),
            targets_by_path: HashMap::new(),
            used_paths: HashSet::new(),
        }
    }

    fn allocate_path(&mut self, parent: &str, name: &str, id: &str) -> String {
        let slug = slugify_segment(name, id);
        let candidate = format!("{parent}/{slug}");
        if self.used_paths.insert(candidate.clone()) {
            return candidate;
        }
        let unique = format!("{parent}/{slug}-{}", short_id_suffix(id));
        self.used_paths.insert(unique.clone());
        unique
    }

    fn record_device(&mut self, device: ClipDevice) {
        self.devices.insert(device.id.clone(), device);
    }

    fn mount_room(
        &mut self,
        rt: &AdapterRuntime,
        room: ClipRoom,
        has_dimming: bool,
        has_color_temp: bool,
    ) -> SdkResult<ThingHandle> {
        if let Some(existing) = self.rooms.get(&room.id) {
            return Ok(existing.handle.clone());
        }

        let grouped_light_id = room
            .services
            .iter()
            .find(|s| s.rtype == "grouped_light")
            .map(|s| s.rid.clone());

        let mut room_schemas = vec![schemas::switch()];
        if has_dimming || grouped_light_id.is_some() {
            room_schemas.push(schemas::brightness());
        }
        if has_color_temp {
            room_schemas.push(schemas::color_temp());
        }

        let rooms_parent = format!("{}/rooms", self.owned_prefix);
        let path = self.allocate_path(&rooms_parent, &room.metadata.name, &room.id);
        let handle = rt.mount_thing(&path, room_schemas.clone(), room_schemas)?;

        for child in &room.children {
            if child.rtype == "device" {
                self.device_to_room.insert(child.rid.clone(), room.id.clone());
            }
        }
        if let Some(ref gl_id) = grouped_light_id {
            self.grouped_light_to_room
                .insert(gl_id.clone(), room.id.clone());
        }

        self.targets_by_path
            .insert(path.clone(), ControlTarget::Room(room.id.clone()));
        self.rooms.insert(
            room.id,
            MountedRoom {
                handle: handle.clone(),
                path,
                grouped_light_id,
            },
        );
        Ok(handle)
    }

    fn resolve_light_room(&self, light: &ClipLight) -> Option<String> {
        if let Some(ref owner) = light.owner {
            if owner.rtype == "device" {
                if let Some(room_id) = self.device_to_room.get(&owner.rid) {
                    return Some(room_id.clone());
                }
            }
        }
        for (dev_id, dev) in &self.devices {
            if dev
                .services
                .iter()
                .any(|s| s.rtype == "light" && s.rid == light.id)
            {
                if let Some(room_id) = self.device_to_room.get(dev_id) {
                    return Some(room_id.clone());
                }
            }
        }
        None
    }

    fn resolve_light_name(&self, light: &ClipLight) -> String {
        if !light.metadata.name.trim().is_empty() {
            return light.metadata.name.clone();
        }
        if let Some(ref owner) = light.owner {
            if let Some(dev) = self.devices.get(&owner.rid) {
                if !dev.metadata.name.trim().is_empty() {
                    return dev.metadata.name.clone();
                }
            }
        }
        light.id.clone()
    }

    fn mount_light(&mut self, rt: &AdapterRuntime, light: &ClipLight) -> SdkResult<ThingHandle> {
        if let Some(existing) = self.lights.get(&light.id) {
            return Ok(existing.handle.clone());
        }

        let room_id = self.resolve_light_room(light);
        let parent = room_id
            .as_ref()
            .and_then(|rid| self.rooms.get(rid))
            .map(|r| r.path.clone())
            .unwrap_or_else(|| format!("{}/lights", self.owned_prefix));
        let display_name = self.resolve_light_name(light);
        let path = self.allocate_path(&parent, &display_name, &light.id);

        let dimmable = light.dimming.is_some();
        let color_temp_bounds = light
            .color_temperature
            .map(|ct| ct.mirek_schema.unwrap_or_default());

        let mut light_schemas: Vec<SchemaName> = vec![schemas::switch()];
        if dimmable {
            light_schemas.push(schemas::brightness());
        }
        if color_temp_bounds.is_some() {
            light_schemas.push(schemas::color_temp());
        }

        let handle = rt.mount_thing(&path, light_schemas.clone(), light_schemas)?;
        self.targets_by_path
            .insert(path, ControlTarget::Light(light.id.clone()));
        self.lights.insert(
            light.id.clone(),
            MountedLight {
                id: light.id.clone(),
                handle: handle.clone(),
                room_id,
                dimmable,
                color_temp_bounds,
            },
        );
        Ok(handle)
    }

    fn remove_light(&mut self, light_id: &str) {
        if let Some(removed) = self.lights.remove(light_id) {
            self.targets_by_path.remove(removed.handle.path().as_str());
        }
    }

    fn remove_room(&mut self, room_id: &str) {
        if let Some(removed) = self.rooms.remove(room_id) {
            self.targets_by_path.remove(&removed.path);
            if let Some(gl_id) = removed.grouped_light_id {
                self.grouped_light_to_room.remove(&gl_id);
            }
        }
    }

    fn room_member_lights(&self, room_id: &str) -> Vec<MountedLight> {
        self.lights
            .values()
            .filter(|l| l.room_id.as_deref() == Some(room_id))
            .cloned()
            .collect()
    }
}

async fn run_hue_session(
    rt: AdapterRuntime,
    http: HttpClient,
    base_url: &str,
    registry: Arc<RwLock<HueRegistry>>,
    discovered_tx: watch::Sender<bool>,
    sse_initial_backoff: Duration,
    sse_max_backoff: Duration,
) -> SdkResult<()> {
    discover_initial_resources(&rt, &http, base_url, &registry).await?;
    let _ = discovered_tx.send(true);

    let sse_url = format!("{base_url}/eventstream/clip/v2");
    let sse_cfg = SseConfig::default().with_backoff(sse_initial_backoff, sse_max_backoff);
    http.stream_sse(&sse_url, sse_cfg, rt.shutdown(), move |ev| {
        let rt = rt.clone();
        let registry = Arc::clone(&registry);
        async move {
            process_sse_event(&rt, &registry, ev);
            Ok(())
        }
    })
    .await
}

async fn discover_initial_resources(
    rt: &AdapterRuntime,
    http: &HttpClient,
    base_url: &str,
    registry: &Arc<RwLock<HueRegistry>>,
) -> SdkResult<()> {
    let devices_url = format!("{base_url}/clip/v2/resource/device");
    let rooms_url = format!("{base_url}/clip/v2/resource/room");
    let lights_url = format!("{base_url}/clip/v2/resource/light");

    let (devices_resp, rooms_resp, lights_resp) = tokio::try_join!(
        http.get_json::<ClipResponse<ClipDevice>>(&devices_url),
        http.get_json::<ClipResponse<ClipRoom>>(&rooms_url),
        http.get_json::<ClipResponse<ClipLight>>(&lights_url),
    )?;

    let devices = devices_resp.into_data()?;
    let rooms = rooms_resp.into_data()?;
    let lights = lights_resp.into_data()?;

    // Precompute room capabilities from member lights via device ownership.
    let mut device_lights: HashMap<String, Vec<&ClipLight>> = HashMap::new();
    for light in &lights {
        if let Some(ref owner) = light.owner {
            if owner.rtype == "device" {
                device_lights
                    .entry(owner.rid.clone())
                    .or_default()
                    .push(light);
            }
        }
    }

    let mut initial_emissions = Vec::with_capacity(lights.len());
    {
        let mut reg = registry.write();
        for device in devices {
            reg.record_device(device);
        }
        for room in rooms {
            let mut has_dimming = false;
            let mut has_color_temp = false;
            for child in &room.children {
                if child.rtype == "device" {
                    if let Some(member_lights) = device_lights.get(&child.rid) {
                        has_dimming |= member_lights.iter().any(|l| l.dimming.is_some());
                        has_color_temp |=
                            member_lights.iter().any(|l| l.color_temperature.is_some());
                    }
                }
            }
            reg.mount_room(rt, room, has_dimming, has_color_temp)?;
        }
        for light in &lights {
            let handle = reg.mount_light(rt, light)?;
            initial_emissions.push((handle, light.on, light.dimming, light.color_temperature));
        }
    }

    for (handle, on, dimming, ct) in initial_emissions {
        emit_state_facts(&handle, on, dimming, ct);
    }

    Ok(())
}

fn process_sse_event(rt: &AdapterRuntime, registry: &Arc<RwLock<HueRegistry>>, ev: SseEvent) {
    let containers: Vec<ClipEventContainer> = match ev.json() {
        Ok(list) => list,
        Err(err) => {
            tracing::warn!(error = %err, "ignoring unparseable Hue CLIP v2 SSE frame");
            return;
        }
    };

    for container in containers {
        match container.event_type.as_str() {
            "update" => {
                for item in container.data {
                    let target_handle = {
                        let reg = registry.read();
                        match item.rtype.as_str() {
                            "light" => reg.lights.get(&item.id).map(|l| l.handle.clone()),
                            "grouped_light" => reg
                                .grouped_light_to_room
                                .get(&item.id)
                                .and_then(|rid| reg.rooms.get(rid))
                                .map(|r| r.handle.clone()),
                            _ => None,
                        }
                    };
                    if let Some(handle) = target_handle {
                        emit_state_facts(&handle, item.on, item.dimming, item.color_temperature);
                    }
                }
            }
            "add" => {
                for item in container.data {
                    match item.rtype.as_str() {
                        "device" => {
                            let device = ClipDevice {
                                id: item.id,
                                metadata: item.metadata.unwrap_or_default(),
                                services: item.services,
                            };
                            registry.write().record_device(device);
                        }
                        "room" => {
                            let room = item.into_clip_room();
                            if let Err(err) = registry.write().mount_room(rt, room, false, false) {
                                tracing::warn!(error = %err, "failed to mount dynamically added Hue room");
                            }
                        }
                        "light" => {
                            let light = item.into_clip_light();
                            let mounted = registry.write().mount_light(rt, &light);
                            match mounted {
                                Ok(handle) => {
                                    emit_state_facts(
                                        &handle,
                                        light.on,
                                        light.dimming,
                                        light.color_temperature,
                                    );
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed to mount dynamically added Hue light");
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            "delete" => {
                let mut reg = registry.write();
                for item in container.data {
                    match item.rtype.as_str() {
                        "light" => reg.remove_light(&item.id),
                        "room" => reg.remove_room(&item.id),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn emit_state_facts(
    handle: &ThingHandle,
    on: Option<ClipOn>,
    dimming: Option<ClipDimming>,
    color_temp: Option<ClipColorTemperature>,
) {
    let (sw, br, ct) = extract_state_facts(on, dimming, color_temp);
    if let Some(sw) = sw {
        if let Err(err) = handle.emit_typed(&sw) {
            tracing::warn!(path = %handle.path(), error = %err, "failed to emit switch@1 fact");
        }
    }
    if let Some(br) = br {
        if let Err(err) = handle.emit_typed(&br) {
            tracing::warn!(path = %handle.path(), error = %err, "failed to emit brightness@1 fact");
        }
    }
    if let Some(ct) = ct {
        if let Err(err) = handle.emit_typed(&ct) {
            tracing::warn!(path = %handle.path(), error = %err, "failed to emit color_temp@1 fact");
        }
    }
}

async fn put_clip_update(
    http: &HttpClient,
    base_url: &str,
    resource_type: &str,
    resource_id: &str,
    update: &ClipLightUpdate,
) -> SdkResult<()> {
    let url = format!("{base_url}/clip/v2/resource/{resource_type}/{resource_id}");
    let resp: ClipResponse<ClipResourceRef> = http.put_json(&url, update).await?;
    let _ = resp.into_data()?;
    Ok(())
}

async fn handle_switch_request(
    req: RequestContext,
    desired: SwitchState,
    http: &HttpClient,
    base_url: &str,
    registry: &Arc<RwLock<HueRegistry>>,
) -> SdkResult<HandlerResponse> {
    let update = ClipLightUpdate::switch(desired.on);
    let plan = resolve_control_plan(registry, req.path().as_str())?;
    match plan {
        ControlPlan::Light(light) => {
            put_clip_update(http, base_url, "light", &light.id, &update).await?;
        }
        ControlPlan::RoomGrouped(gl_id) => {
            put_clip_update(http, base_url, "grouped_light", &gl_id, &update).await?;
        }
        ControlPlan::RoomLights(lights) => {
            for light in lights {
                put_clip_update(http, base_url, "light", &light.id, &update).await?;
            }
        }
    }
    let _ = req.emit_typed_fact_caused_by(&desired);
    HandlerResponse::typed(&desired)
}

async fn handle_brightness_request(
    req: RequestContext,
    desired: BrightnessState,
    http: &HttpClient,
    base_url: &str,
    registry: &Arc<RwLock<HueRegistry>>,
) -> SdkResult<HandlerResponse> {
    let hue_pct = level_to_hue_brightness(desired.level)?;
    let update = ClipLightUpdate::brightness(hue_pct);
    let plan = resolve_control_plan(registry, req.path().as_str())?;
    match plan {
        ControlPlan::Light(light) => {
            if !light.dimmable {
                return Err(SdkError::handler(
                    "unsupported_capability",
                    format!("light at '{}' does not support dimming", req.path()),
                ));
            }
            put_clip_update(http, base_url, "light", &light.id, &update).await?;
        }
        ControlPlan::RoomGrouped(gl_id) => {
            put_clip_update(http, base_url, "grouped_light", &gl_id, &update).await?;
        }
        ControlPlan::RoomLights(lights) => {
            let dimmable: Vec<_> = lights.into_iter().filter(|l| l.dimmable).collect();
            if dimmable.is_empty() {
                return Err(SdkError::handler(
                    "unsupported_capability",
                    format!("room at '{}' has no dimmable lights", req.path()),
                ));
            }
            for light in dimmable {
                put_clip_update(http, base_url, "light", &light.id, &update).await?;
            }
        }
    }
    let confirmed = BrightnessState {
        level: hue_brightness_to_level(hue_pct),
    };
    let _ = req.emit_typed_fact_caused_by(&confirmed);
    HandlerResponse::typed(&confirmed)
}

async fn handle_color_temp_request(
    req: RequestContext,
    desired: ColorTempState,
    http: &HttpClient,
    base_url: &str,
    registry: &Arc<RwLock<HueRegistry>>,
) -> SdkResult<HandlerResponse> {
    let plan = resolve_control_plan(registry, req.path().as_str())?;
    let confirmed = match plan {
        ControlPlan::Light(light) => {
            let bounds = light.color_temp_bounds.ok_or_else(|| {
                SdkError::handler(
                    "unsupported_capability",
                    format!(
                        "light at '{}' does not support color_temperature",
                        req.path()
                    ),
                )
            })?;
            let (mirek, confirmed) = color_temp_to_mirek(&desired, bounds)?;
            let update = ClipLightUpdate::color_temp(mirek);
            put_clip_update(http, base_url, "light", &light.id, &update).await?;
            confirmed
        }
        ControlPlan::RoomGrouped(gl_id) => {
            let (mirek, confirmed) = color_temp_to_mirek(&desired, ClipMirekSchema::default())?;
            let update = ClipLightUpdate::color_temp(mirek);
            put_clip_update(http, base_url, "grouped_light", &gl_id, &update).await?;
            confirmed
        }
        ControlPlan::RoomLights(lights) => {
            let capable: Vec<_> = lights
                .into_iter()
                .filter_map(|l| l.color_temp_bounds.map(|b| (l, b)))
                .collect();
            if capable.is_empty() {
                return Err(SdkError::handler(
                    "unsupported_capability",
                    format!(
                        "room at '{}' has no color-temperature capable lights",
                        req.path()
                    ),
                ));
            }
            let mut last_confirmed = None;
            for (light, bounds) in capable {
                let (mirek, confirmed) = color_temp_to_mirek(&desired, bounds)?;
                let update = ClipLightUpdate::color_temp(mirek);
                put_clip_update(http, base_url, "light", &light.id, &update).await?;
                last_confirmed = Some(confirmed);
            }
            last_confirmed.expect("capable list is non-empty")
        }
    };
    let _ = req.emit_typed_fact_caused_by(&confirmed);
    HandlerResponse::typed(&confirmed)
}

struct LightTarget {
    id: String,
    dimmable: bool,
    color_temp_bounds: Option<ClipMirekSchema>,
}

impl From<&MountedLight> for LightTarget {
    fn from(light: &MountedLight) -> Self {
        Self {
            id: light.id.clone(),
            dimmable: light.dimmable,
            color_temp_bounds: light.color_temp_bounds,
        }
    }
}

enum ControlPlan {
    Light(LightTarget),
    RoomGrouped(String),
    RoomLights(Vec<LightTarget>),
}

fn resolve_control_plan(
    registry: &Arc<RwLock<HueRegistry>>,
    path: &str,
) -> SdkResult<ControlPlan> {
    let reg = registry.read();
    let target = reg.targets_by_path.get(path).cloned().ok_or_else(|| {
        SdkError::handler(
            "resource_not_found",
            format!("no active Hue resource mounted at '{path}'"),
        )
    })?;
    match target {
        ControlTarget::Light(id) => {
            let light = reg.lights.get(&id).ok_or_else(|| {
                SdkError::handler(
                    "resource_not_found",
                    format!("Hue light '{id}' is no longer mounted"),
                )
            })?;
            Ok(ControlPlan::Light(LightTarget::from(light)))
        }
        ControlTarget::Room(room_id) => {
            let room = reg.rooms.get(&room_id).ok_or_else(|| {
                SdkError::handler(
                    "resource_not_found",
                    format!("Hue room '{room_id}' is no longer mounted"),
                )
            })?;
            if let Some(ref gl_id) = room.grouped_light_id {
                Ok(ControlPlan::RoomGrouped(gl_id.clone()))
            } else {
                let members = reg
                    .room_member_lights(&room_id)
                    .iter()
                    .map(LightTarget::from)
                    .collect();
                Ok(ControlPlan::RoomLights(members))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_core::{Adapter, EgressRule, SandboxCapability, SecretMode};

    #[test]
    fn config_debug_redacts_application_key() {
        let cfg = HueAdapterConfig::new("https://127.0.0.1:8443", "super-secret-hue-key");
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super-secret-hue-key"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn manifest_declares_local_egress_and_secret_modes() {
        let direct = HueAdapter::build(HueAdapterConfig::new(
            "https://127.0.0.1:8443",
            "local-key",
        ))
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
    }
}
