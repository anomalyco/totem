//! Lutron Caseta LEAP Adapter built on `totem-adapter-sdk` (`AdapterApp` + `TcpJsonClient`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use tokio::sync::{mpsc, watch};
use totem_adapter_sdk::schemas::{self, BrightnessState, OccupancyState, SwitchState};
use totem_adapter_sdk::tcp_json::{
    StreamConnector, TcpJsonClient, TcpJsonConfig, TlsConnector, TlsConnectorConfig,
    DEFAULT_MAX_JSON_LINE_BYTES,
};
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, EgressPolicy, HandlerResponse, SdkError, SdkResult, ThingHandle,
};

use crate::leap::{
    extract_occupancy_statuses, extract_zone_statuses, href_id, AreasBody, CommuniqueType,
    DevicesBody, LeapMessage, OccupancyGroupsBody, OccupancyStatus, ZoneKind, ZoneStatus,
    ZonesBody, AREA_URL, DEFAULT_LEAP_PORT, DEVICE_URL, OCCUPANCY_GROUP_STATUS_URL,
    OCCUPANCY_GROUP_URL, PING_URL, ZONE_STATUS_URL, ZONE_URL,
};

/// Configuration for [`build_lutron_adapter`] and [`build_lutron_tls_adapter`].
#[derive(Debug, Clone)]
pub struct LutronConfig {
    pub adapter_name: String,
    pub owned_prefix: String,
    pub egress_cidrs: Vec<String>,
    pub request_timeout: Duration,
    pub keepalive_interval: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_line_bytes: usize,
    /// When `true`, mounts discovered zones and occupancy groups under human-readable
    /// `<owned_prefix>/<area_slug>/<name_slug>` paths instead of `<owned_prefix>/zone/<id>`.
    pub friendly_paths: bool,
}

impl Default for LutronConfig {
    fn default() -> Self {
        Self {
            adapter_name: "lutron".to_string(),
            owned_prefix: "/lutron".to_string(),
            egress_cidrs: vec![
                "127.0.0.0/8".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            request_timeout: Duration::from_secs(5),
            keepalive_interval: Duration::from_secs(30),
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(10),
            max_line_bytes: DEFAULT_MAX_JSON_LINE_BYTES,
            friendly_paths: false,
        }
    }
}

impl LutronConfig {
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    pub fn with_egress_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.egress_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    pub fn with_keepalive_interval(mut self, interval: Duration) -> Self {
        self.keepalive_interval = interval;
        self
    }

    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max;
        self
    }

    pub fn with_friendly_paths(mut self, enabled: bool) -> Self {
        self.friendly_paths = enabled;
        self
    }

    /// Canonical Totem Path for a discovered LEAP zone ID.
    pub fn zone_path(&self, zone_id: &str) -> String {
        format!("{}/zone/{zone_id}", self.owned_prefix.trim_end_matches('/'))
    }

    /// Canonical Totem Path for a discovered LEAP occupancy group ID.
    pub fn occupancy_path(&self, group_id: &str) -> String {
        format!(
            "{}/occupancy/{group_id}",
            self.owned_prefix.trim_end_matches('/')
        )
    }
}

/// Builds a mutual-TLS [`TlsConnectorConfig`] for a Lutron Smart Bridge on port `8081`.
pub fn leap_tls_config(
    host: impl AsRef<str>,
    server_name: impl Into<String>,
    bridge_ca_pem: impl Into<Vec<u8>>,
    client_cert_pem: impl Into<Vec<u8>>,
    client_key_pem: impl Into<Vec<u8>>,
) -> TlsConnectorConfig {
    let addr = format!("{}:{DEFAULT_LEAP_PORT}", host.as_ref());
    TlsConnectorConfig::new(addr, server_name)
        .pin_only_custom_ca(bridge_ca_pem)
        .with_client_auth_pem(client_cert_pem, client_key_pem)
}

#[derive(Clone)]
struct MountedZone {
    zone_id: String,
    kind: ZoneKind,
    handle: ThingHandle,
}

#[derive(Clone)]
struct MountedOccupancy {
    handle: ThingHandle,
}

#[derive(Default)]
struct TopologyState {
    zones_by_id: HashMap<String, MountedZone>,
    zone_ids_by_path: HashMap<String, String>,
    occupancy_by_id: HashMap<String, MountedOccupancy>,
}

/// Thin `StreamConnector` wrapper notifying a watch channel on every fresh connection
/// so the adapter re-runs discovery and re-subscribes automatically after reconnects.
struct ObservingConnector<C> {
    inner: C,
    connect_tx: watch::Sender<u64>,
    generation: AtomicU64,
}

impl<C> ObservingConnector<C> {
    fn new(inner: C, connect_tx: watch::Sender<u64>) -> Self {
        Self {
            inner,
            connect_tx,
            generation: AtomicU64::new(0),
        }
    }
}

#[async_trait]
impl<C: StreamConnector> StreamConnector for ObservingConnector<C> {
    type Stream = C::Stream;

    async fn connect(&self) -> SdkResult<Self::Stream> {
        let stream = self.inner.connect().await?;
        let next_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.connect_tx.send(next_gen);
        Ok(stream)
    }
}

/// Builds the mutual-TLS [`TlsConnector`] used by [`build_lutron_tls_adapter`].
///
/// The manifest's declared `egress_cidrs` are attached to the TLS config as an [`EgressPolicy`],
/// so the policy declared to the Totem core and the policy enforced on the actual TLS dial are
/// the same list. [`TlsConnector::connect`] resolves the host once, validates every resolved
/// address against this policy and dials the validated [`std::net::SocketAddr`] directly, so a
/// second DNS answer cannot redirect the connection to a public or cloud-metadata address.
///
/// `config.egress_cidrs` wins unconditionally: a caller cannot loosen the manifest declaration by
/// pre-attaching a wider policy, and a stricter pre-attached policy is irrelevant because the
/// declared list is already the authoritative bound.
pub fn build_lutron_tls_connector(
    config: &LutronConfig,
    tls_config: TlsConnectorConfig,
) -> SdkResult<TlsConnector> {
    let policy = EgressPolicy::local_only(config.egress_cidrs.clone());
    TlsConnector::new(tls_config.with_egress_policy(policy))
}

/// Builds a Lutron Caseta LEAP [`AdapterApp`] over a mutual-TLS [`TlsConnector`].
pub fn build_lutron_tls_adapter(
    config: LutronConfig,
    tls_config: TlsConnectorConfig,
) -> SdkResult<Arc<AdapterApp>> {
    let connector = build_lutron_tls_connector(&config, tls_config)?;
    build_lutron_adapter(config, connector)
}

/// Builds a Lutron Caseta LEAP [`AdapterApp`] using any [`StreamConnector`] (TLS, TCP, or duplex).
pub fn build_lutron_adapter<C: StreamConnector + Clone>(
    config: LutronConfig,
    connector: C,
) -> SdkResult<Arc<AdapterApp>> {
    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let zone_glob = if config.friendly_paths {
        format!("{prefix}/**")
    } else {
        format!("{prefix}/zone/*")
    };

    let topology = Arc::new(RwLock::new(TopologyState::default()));
    let client_slot: Arc<Mutex<Option<TcpJsonClient>>> = Arc::new(Mutex::new(None));

    let sw_topology = Arc::clone(&topology);
    let sw_client = Arc::clone(&client_slot);
    let br_topology = Arc::clone(&topology);
    let br_client = Arc::clone(&client_slot);
    let run_topology = Arc::clone(&topology);
    let run_client = Arc::clone(&client_slot);
    let run_cfg = config.clone();

    let app = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
        .egress_local_only(config.egress_cidrs)
        .bidirectional_typed_schema::<SwitchState>()
        .bidirectional_typed_schema::<BrightnessState>()
        .emit_typed_schema::<OccupancyState>()
        .on_request_typed::<SwitchState, _, _>(&zone_glob, move |req, desired| {
            let topology = Arc::clone(&sw_topology);
            let client_slot = Arc::clone(&sw_client);
            async move {
                let zone = lookup_zone_by_path(&topology, req.path().as_str())?;
                let tcp = active_client(&client_slot)?;
                let leap_level: u8 = if desired.on { 100 } else { 0 };
                let reply_val = tcp
                    .request(LeapMessage::go_to_level(&zone.zone_id, leap_level).to_value()?)
                    .await?;
                let reply = LeapMessage::from_value(reply_val)?;
                reply.check_status()?;

                let status = extract_zone_statuses(reply.body.as_ref()).into_iter().next();
                let confirmed_on = status
                    .as_ref()
                    .and_then(ZoneStatus::is_on)
                    .unwrap_or(desired.on);
                let confirmed_level = status
                    .as_ref()
                    .and_then(ZoneStatus::normalized_level)
                    .unwrap_or(if confirmed_on { 1.0 } else { 0.0 });

                let switch_state = SwitchState { on: confirmed_on };
                let _ = req.emit_typed_fact_caused_by(&switch_state);
                if zone.kind == ZoneKind::Dimmer {
                    let _ = req.emit_typed_fact_caused_by(&BrightnessState {
                        level: confirmed_level,
                    });
                }
                HandlerResponse::typed(&switch_state)
            }
        })?
        .on_request_typed::<BrightnessState, _, _>(&zone_glob, move |req, desired| {
            let topology = Arc::clone(&br_topology);
            let client_slot = Arc::clone(&br_client);
            async move {
                if !desired.level.is_finite() || !(0.0..=1.0).contains(&desired.level) {
                    return Err(SdkError::handler(
                        "invalid_level",
                        format!("brightness level must be in 0.0..=1.0, got {}", desired.level),
                    ));
                }
                let zone = lookup_zone_by_path(&topology, req.path().as_str())?;
                if zone.kind != ZoneKind::Dimmer {
                    return Err(SdkError::handler(
                        "not_dimmable",
                        format!("zone '{}' does not support brightness@1", zone.zone_id),
                    ));
                }
                let tcp = active_client(&client_slot)?;
                let leap_level = (desired.level * 100.0).round() as u8;
                let reply_val = tcp
                    .request(LeapMessage::go_to_level(&zone.zone_id, leap_level).to_value()?)
                    .await?;
                let reply = LeapMessage::from_value(reply_val)?;
                reply.check_status()?;

                let status = extract_zone_statuses(reply.body.as_ref()).into_iter().next();
                let confirmed_level = status
                    .as_ref()
                    .and_then(ZoneStatus::normalized_level)
                    .unwrap_or_else(|| f64::from(leap_level) / 100.0);

                let brightness_state = BrightnessState {
                    level: confirmed_level,
                };
                let _ = req.emit_typed_fact_caused_by(&brightness_state);
                let _ = req.emit_typed_fact_caused_by(&SwitchState {
                    on: confirmed_level > 0.0,
                });
                HandlerResponse::typed(&brightness_state)
            }
        })?
        .on_run(move |rt| {
            let connector = connector.clone();
            let topology = Arc::clone(&run_topology);
            let client_slot = Arc::clone(&run_client);
            let cfg = run_cfg.clone();
            async move {
                let (connect_tx, connect_rx) = watch::channel(0u64);
                let observing = ObservingConnector::new(connector, connect_tx);
                let tcp_cfg = TcpJsonConfig::default()
                    .with_tag_field("Header.ClientTag")
                    .with_max_line_bytes(cfg.max_line_bytes)
                    .with_request_timeout(cfg.request_timeout)
                    .with_keepalive(cfg.keepalive_interval, LeapMessage::ping_request().to_value()?)
                    .with_backoff(cfg.initial_backoff, cfg.max_backoff);

                let (client, notifs) = TcpJsonClient::spawn(observing, tcp_cfg, rt.shutdown());
                *client_slot.lock() = Some(client.clone());

                let sync_fut = run_sync_loop(
                    client,
                    connect_rx,
                    rt.clone(),
                    Arc::clone(&topology),
                    cfg,
                );
                let notif_fut = run_notification_loop(notifs, topology, rt.shutdown());
                tokio::join!(sync_fut, notif_fut);
                Ok(())
            }
        })
        .build()?;

    Ok(Arc::new(app))
}

fn lookup_zone_by_path(topology: &RwLock<TopologyState>, path: &str) -> SdkResult<MountedZone> {
    let guard = topology.read();
    let zone_id = guard
        .zone_ids_by_path
        .get(path)
        .ok_or_else(|| SdkError::handler("unknown_zone", format!("no LEAP zone at '{path}'")))?;
    guard
        .zones_by_id
        .get(zone_id)
        .cloned()
        .ok_or_else(|| SdkError::handler("unknown_zone", format!("zone '{zone_id}' not mounted")))
}

fn active_client(slot: &Mutex<Option<TcpJsonClient>>) -> SdkResult<TcpJsonClient> {
    let client = slot
        .lock()
        .clone()
        .ok_or_else(|| SdkError::Disconnected("LEAP client not started".to_string()))?;
    if !client.is_connected() {
        return Err(SdkError::Disconnected(
            "LEAP bridge is currently disconnected".to_string(),
        ));
    }
    Ok(client)
}

async fn run_sync_loop(
    client: TcpJsonClient,
    mut connect_rx: watch::Receiver<u64>,
    rt: AdapterRuntime,
    topology: Arc<RwLock<TopologyState>>,
    cfg: LutronConfig,
) {
    let mut shutdown = rt.shutdown();
    let mut last_gen = 0u64;

    loop {
        let current_gen = *connect_rx.borrow_and_update();
        if current_gen > last_gen {
            last_gen = current_gen;
            if client.wait_connected().await.is_err() {
                break;
            }
            if let Err(err) = sync_bridge(&client, &rt, &topology, &cfg).await {
                tracing::warn!(
                    generation = current_gen,
                    error = %err,
                    "LEAP discovery/subscription sync failed; waiting for next connection"
                );
            }
            continue;
        }

        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            changed = connect_rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
        }
    }
}

async fn sync_bridge(
    client: &TcpJsonClient,
    rt: &AdapterRuntime,
    topology: &RwLock<TopologyState>,
    cfg: &LutronConfig,
) -> SdkResult<()> {
    let areas: AreasBody = leap_read(client, AREA_URL).await?.parse_body()?;
    let devices: DevicesBody = leap_read(client, DEVICE_URL).await?.parse_body()?;
    let zones: ZonesBody = leap_read(client, ZONE_URL).await?.parse_body()?;
    let occupancy_groups: OccupancyGroupsBody =
        leap_read(client, OCCUPANCY_GROUP_URL).await?.parse_body()?;

    tracing::debug!(
        areas = areas.areas.len(),
        devices = devices.devices.len(),
        zones = zones.zones.len(),
        occupancy_groups = occupancy_groups.occupancy_groups.len(),
        "LEAP discovery completed"
    );

    // Map area hrefs -> slugs and zone/device hrefs -> area hrefs for friendly path mounting.
    let area_slug_by_href: HashMap<String, String> = areas
        .areas
        .iter()
        .filter(|a| !a.name.eq_ignore_ascii_case("root"))
        .map(|a| (a.href.clone(), slugify_segment(&a.name)))
        .collect();
    let mut area_href_by_zone: HashMap<String, String> = HashMap::new();
    for area in &areas.areas {
        for zref in &area.associated_zones {
            area_href_by_zone.insert(zref.href.clone(), area.href.clone());
        }
    }

    // Map each zone href to its backing device type (and area) when available.
    let mut device_type_by_zone: HashMap<String, String> = HashMap::new();
    for dev in &devices.devices {
        if let Some(ref dtype) = dev.device_type {
            for zref in &dev.local_zones {
                device_type_by_zone.insert(zref.href.clone(), dtype.clone());
            }
        }
        if let Some(ref area) = dev.associated_area {
            for zref in &dev.local_zones {
                area_href_by_zone
                    .entry(zref.href.clone())
                    .or_insert_with(|| area.href.clone());
            }
        }
    }

    for zone in &zones.zones {
        let Some(zone_id) = href_id(&zone.href) else {
            continue;
        };
        let device_type = device_type_by_zone.get(&zone.href).map(String::as_str);
        let kind = ZoneKind::classify(zone.control_type.as_deref(), device_type);
        let path = if cfg.friendly_paths {
            let area_slug = zone
                .associated_area
                .as_ref()
                .map(|a| a.href.as_str())
                .or_else(|| area_href_by_zone.get(&zone.href).map(String::as_str))
                .and_then(|href| area_slug_by_href.get(href))
                .filter(|s| !s.is_empty());
            let name_slug = slugify_segment(&zone.name);
            let prefix = cfg.owned_prefix.trim_end_matches('/');
            match (area_slug, name_slug.is_empty()) {
                (Some(area), false) => format!("{prefix}/{area}/{name_slug}"),
                (None, false) => format!("{prefix}/{name_slug}"),
                _ => cfg.zone_path(zone_id),
            }
        } else {
            cfg.zone_path(zone_id)
        };

        let handle = match rt.thing(&path) {
            Some(existing) => existing,
            None => {
                let (emitted, accepted) = match kind {
                    ZoneKind::Dimmer => (
                        vec![schemas::switch(), schemas::brightness()],
                        vec![schemas::switch(), schemas::brightness()],
                    ),
                    ZoneKind::Switch => (vec![schemas::switch()], vec![schemas::switch()]),
                };
                rt.mount_thing(&path, emitted, accepted)?
            }
        };

        let mut guard = topology.write();
        guard.zone_ids_by_path.insert(path, zone_id.to_string());
        guard.zones_by_id.insert(
            zone_id.to_string(),
            MountedZone {
                zone_id: zone_id.to_string(),
                kind,
                handle,
            },
        );
    }

    for group in &occupancy_groups.occupancy_groups {
        let Some(group_id) = href_id(&group.href) else {
            continue;
        };
        if cfg.friendly_paths && group.associated_sensors.is_empty() {
            continue;
        }
        let path = if cfg.friendly_paths {
            let area_slug = group
                .associated_areas
                .first()
                .and_then(|a| area_slug_by_href.get(&a.href))
                .filter(|s| !s.is_empty());
            let prefix = cfg.owned_prefix.trim_end_matches('/');
            match area_slug {
                Some(area) => format!("{prefix}/{area}/{area}_occupancy"),
                None => cfg.occupancy_path(group_id),
            }
        } else {
            cfg.occupancy_path(group_id)
        };
        let handle = match rt.thing(&path) {
            Some(existing) => existing,
            None => rt.mount_thing(&path, vec![schemas::occupancy()], Vec::new())?,
        };
        topology
            .write()
            .occupancy_by_id
            .insert(group_id.to_string(), MountedOccupancy { handle });
    }

    let zone_sub = leap_subscribe(client, ZONE_STATUS_URL).await?;
    emit_zone_statuses(topology, &extract_zone_statuses(zone_sub.body.as_ref()));

    let occ_sub = leap_subscribe(client, OCCUPANCY_GROUP_STATUS_URL).await?;
    emit_occupancy_statuses(topology, &extract_occupancy_statuses(occ_sub.body.as_ref()));

    Ok(())
}

async fn leap_read(client: &TcpJsonClient, url: &str) -> SdkResult<LeapMessage> {
    let raw = client
        .request(LeapMessage::read_request(url).to_value()?)
        .await?;
    let msg = LeapMessage::from_value(raw)?;
    msg.check_status()?;
    Ok(msg)
}

async fn leap_subscribe(client: &TcpJsonClient, url: &str) -> SdkResult<LeapMessage> {
    let raw = client
        .request(LeapMessage::subscribe_request(url).to_value()?)
        .await?;
    let msg = LeapMessage::from_value(raw)?;
    msg.check_status()?;
    Ok(msg)
}

async fn run_notification_loop(
    mut notifs: mpsc::Receiver<serde_json::Value>,
    topology: Arc<RwLock<TopologyState>>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            maybe_val = notifs.recv() => {
                let Some(val) = maybe_val else {
                    break;
                };
                match LeapMessage::from_value(val) {
                    Ok(msg) => handle_push_message(&topology, &msg),
                    Err(err) => {
                        tracing::debug!(error = %err, "ignoring unrecognized LEAP push frame");
                    }
                }
            }
        }
    }
}

fn handle_push_message(topology: &RwLock<TopologyState>, msg: &LeapMessage) {
    if msg.header.url == PING_URL {
        tracing::debug!("received LEAP ping response");
        return;
    }
    if !matches!(
        msg.communique_type,
        CommuniqueType::UpdateResponse | CommuniqueType::ReadResponse
    ) {
        return;
    }

    let zone_statuses = extract_zone_statuses(msg.body.as_ref());
    if !zone_statuses.is_empty() {
        emit_zone_statuses(topology, &zone_statuses);
    }

    let occ_statuses = extract_occupancy_statuses(msg.body.as_ref());
    if !occ_statuses.is_empty() {
        emit_occupancy_statuses(topology, &occ_statuses);
    }
}

fn emit_zone_statuses(topology: &RwLock<TopologyState>, statuses: &[ZoneStatus]) {
    for status in statuses {
        let Some(zone_id) = status.zone.id() else {
            continue;
        };
        let mounted = topology.read().zones_by_id.get(zone_id).cloned();
        let Some(zone) = mounted else {
            continue;
        };

        match zone.kind {
            ZoneKind::Dimmer => {
                if let Some(level) = status.normalized_level() {
                    let _ = zone.handle.emit_typed(&BrightnessState { level });
                    let _ = zone.handle.emit_typed(&SwitchState { on: level > 0.0 });
                }
            }
            ZoneKind::Switch => {
                if let Some(on) = status.is_on() {
                    let _ = zone.handle.emit_typed(&SwitchState { on });
                }
            }
        }
    }
}

fn emit_occupancy_statuses(
    topology: &RwLock<TopologyState>,
    statuses: &[crate::leap::OccupancyGroupStatus],
) {
    for status in statuses {
        let Some(group_id) = status.occupancy_group.id() else {
            continue;
        };
        let occupied = match status.occupancy_status {
            OccupancyStatus::Occupied => true,
            OccupancyStatus::Unoccupied => false,
            OccupancyStatus::Unknown | OccupancyStatus::Other => continue,
        };
        let mounted = topology.read().occupancy_by_id.get(group_id).cloned();
        if let Some(group) = mounted {
            let _ = group.handle.emit_typed(&OccupancyState { occupied });
        }
    }
}

fn slugify_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}
