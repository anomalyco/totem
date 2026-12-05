//! Lutron Caseta LEAP Adapter built on `totem-adapter-sdk` (`AdapterApp` + `TcpJsonClient`).
//!
//! This module is the imperative shell. Every decision about topology resolution, path policy,
//! status projection and outbound `GoToLevel` encoding lives in [`crate::pure_codec`]; this file
//! only performs the effects that reducer describes: mounting Things, emitting Facts, sending
//! LEAP frames over the bridge connection and answering Requests.
//!
//! # The last word is the bridge's newest
//!
//! The notification loop publishes the zone statuses the bridge pushes while request handlers
//! publish a confirmation built from the bridge's answer, in separate tasks. Both publish
//! through one [`LastWord`]: a confirmation is published only while its command is the newest
//! one to that zone and the bridge has pushed nothing about the zone since the command went
//! out. The bridge pushes every change it makes, so its push is the newer word and the
//! confirmation only fills the gap until it arrives. Nothing changes on the wire.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use tokio::sync::{mpsc, watch};
use totem_adapter_sdk::schemas::{self, BrightnessState, OccupancyState, SwitchState, TypedSchema};
use totem_adapter_sdk::tcp_json::{
    StreamConnector, TcpJsonClient, TcpJsonConfig, TlsConnector, TlsConnectorConfig,
    DEFAULT_MAX_JSON_LINE_BYTES,
};
use totem_adapter_sdk::totem_core::SchemaName;
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, EgressPolicy, HandlerResponse, LastWord, RequestContext, SdkError,
    SdkResult, ThingHandle, WordStamp,
};

use crate::leap::{
    AreasBody, DevicesBody, LeapMessage, OccupancyGroupsBody, ZonesBody, AREA_URL,
    DEFAULT_LEAP_PORT, DEVICE_URL, OCCUPANCY_GROUP_STATUS_URL, OCCUPANCY_GROUP_URL,
    ZONE_STATUS_URL, ZONE_URL,
};
use crate::pure_codec::{
    self, LutronCommand, LutronEffect, LutronFact, LutronInput, LutronReducer, LutronSchema,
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
        pure_codec::zone_path(&self.owned_prefix, zone_id)
    }

    /// Canonical Totem Path for a discovered LEAP occupancy group ID.
    pub fn occupancy_path(&self, group_id: &str) -> String {
        pure_codec::occupancy_path(&self.owned_prefix, group_id)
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

    // The reducer owns the whole topology model; the runtime resolves Things by path.
    let reducer = Arc::new(RwLock::new(LutronReducer::new(
        config.owned_prefix.clone(),
        config.friendly_paths,
    )));
    let client_slot: Arc<Mutex<Option<TcpJsonClient>>> = Arc::new(Mutex::new(None));
    let words = Arc::new(LastWord::new());

    let sw_reducer = Arc::clone(&reducer);
    let sw_client = Arc::clone(&client_slot);
    let sw_words = Arc::clone(&words);
    let br_reducer = Arc::clone(&reducer);
    let br_client = Arc::clone(&client_slot);
    let br_words = Arc::clone(&words);
    let run_reducer = Arc::clone(&reducer);
    let run_client = Arc::clone(&client_slot);
    let run_words = Arc::clone(&words);
    let run_cfg = config.clone();

    let app = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
        .egress_local_only(config.egress_cidrs)
        .bidirectional_typed_schema::<SwitchState>()
        .bidirectional_typed_schema::<BrightnessState>()
        .emit_typed_schema::<OccupancyState>()
        .on_request_typed::<SwitchState, _, _>(&zone_glob, move |req, desired| {
            let reducer = Arc::clone(&sw_reducer);
            let client_slot = Arc::clone(&sw_client);
            let words = Arc::clone(&sw_words);
            async move {
                let effects = {
                    let mut guard = reducer.write();
                    guard.reduce(LutronInput::SwitchRequest {
                        path: req.path().as_str().to_string(),
                        on: desired.on,
                    })
                };
                let (message, command) = send_plan(effects)?;
                let tcp = active_client(&client_slot)?;
                let sent = words.command_started(req.path().as_str());
                let raw = tcp.request(message.to_value()?).await?;
                let reply = pure_codec::decode_leap_frame(&raw)?;
                let effects = {
                    let mut guard = reducer.write();
                    guard.reduce(LutronInput::CommandReply { command, reply })
                };
                respond(&req, &words, sent, effects)
            }
        })?
        .on_request_typed::<BrightnessState, _, _>(&zone_glob, move |req, desired| {
            let reducer = Arc::clone(&br_reducer);
            let client_slot = Arc::clone(&br_client);
            let words = Arc::clone(&br_words);
            async move {
                let effects = {
                    let mut guard = reducer.write();
                    guard.reduce(LutronInput::BrightnessRequest {
                        path: req.path().as_str().to_string(),
                        level: desired.level,
                    })
                };
                let (message, command) = send_plan(effects)?;
                let tcp = active_client(&client_slot)?;
                let sent = words.command_started(req.path().as_str());
                let raw = tcp.request(message.to_value()?).await?;
                let reply = pure_codec::decode_leap_frame(&raw)?;
                let effects = {
                    let mut guard = reducer.write();
                    guard.reduce(LutronInput::CommandReply { command, reply })
                };
                respond(&req, &words, sent, effects)
            }
        })?
        .on_run(move |rt| {
            let connector = connector.clone();
            let reducer = Arc::clone(&run_reducer);
            let client_slot = Arc::clone(&run_client);
            let words = Arc::clone(&run_words);
            let cfg = run_cfg.clone();
            async move {
                let (connect_tx, connect_rx) = watch::channel(0u64);
                let observing = ObservingConnector::new(connector, connect_tx);
                let tcp_cfg = TcpJsonConfig::default()
                    .with_tag_field("Header.ClientTag")
                    .with_max_line_bytes(cfg.max_line_bytes)
                    .with_request_timeout(cfg.request_timeout)
                    .with_keepalive(
                        cfg.keepalive_interval,
                        LeapMessage::ping_request().to_value()?,
                    )
                    .with_backoff(cfg.initial_backoff, cfg.max_backoff)
                    .with_connection_report(rt.connection_report());

                let (client, notifs) = TcpJsonClient::spawn(observing, tcp_cfg, rt.shutdown());
                *client_slot.lock() = Some(client.clone());

                let sync_fut = run_sync_loop(
                    client,
                    connect_rx,
                    rt.clone(),
                    Arc::clone(&reducer),
                    Arc::clone(&words),
                );
                let notif_fut =
                    run_notification_loop(notifs, reducer, rt.clone(), rt.shutdown(), words);
                tokio::join!(sync_fut, notif_fut);
                Ok(())
            }
        })
        .build()?;

    Ok(Arc::new(app))
}

/// Turns a request's effects into the single LEAP frame to send, or the rejection to answer with.
fn send_plan(effects: Vec<LutronEffect>) -> SdkResult<(LeapMessage, LutronCommand)> {
    let mut planned: Option<(LeapMessage, LutronCommand)> = None;
    for effect in effects {
        match effect {
            LutronEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
            LutronEffect::SendLeap { message, command } => planned = Some((message, command)),
            other => {
                tracing::debug!(
                    effect = ?other,
                    "ignoring an unexpected reducer effect for a request"
                );
            }
        }
    }
    planned.ok_or_else(|| {
        SdkError::Protocol("the reducer produced no LEAP command for this request".to_string())
    })
}

/// Emits the reply's facts in order and returns the correlated Response payload.
///
/// The facts go out through `words`, and only while the command sent at `sent` is the newest
/// one to the zone and the bridge has pushed nothing about it since; see the module
/// documentation.
fn respond(
    req: &RequestContext,
    words: &LastWord,
    sent: WordStamp,
    effects: Vec<LutronEffect>,
) -> SdkResult<HandlerResponse> {
    for effect in effects {
        match effect {
            LutronEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
            LutronEffect::Respond { fact, caused_facts } => {
                words.confirm(req.path().as_str(), sent, sent, || {
                    emit_caused_fact(req, &fact);
                    for caused in &caused_facts {
                        emit_caused_fact(req, caused);
                    }
                });
                return typed_response(&fact);
            }
            other => {
                tracing::debug!(
                    effect = ?other,
                    "ignoring an unexpected reducer effect for a reply"
                );
            }
        }
    }
    Err(SdkError::Protocol(
        "the reducer produced no response for this reply".to_string(),
    ))
}

fn emit_caused_fact(req: &RequestContext, fact: &LutronFact) {
    match fact {
        LutronFact::Switch(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
        }
        LutronFact::Brightness(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
        }
        LutronFact::Occupancy(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
        }
    }
}

fn typed_response(fact: &LutronFact) -> SdkResult<HandlerResponse> {
    match fact {
        LutronFact::Switch(state) => HandlerResponse::typed(state),
        LutronFact::Brightness(state) => HandlerResponse::typed(state),
        LutronFact::Occupancy(state) => HandlerResponse::typed(state),
    }
}

fn schema_name(schema: LutronSchema) -> SchemaName {
    match schema {
        LutronSchema::Switch => schemas::switch(),
        LutronSchema::Brightness => schemas::brightness(),
        LutronSchema::Occupancy => schemas::occupancy(),
    }
}

/// Performs discovery's mount effects, re-using an already mounted Thing so `ThingId`s stay
/// immutable across reconnects.
///
/// A mount the core refuses (an invalid path, a path owned by another adapter, a rejected
/// schema set) is reported and the offending entry is forgotten, so discovery continues and the
/// status subscriptions are still made: one bad Thing must never silence the whole bridge.
fn perform_mounts(
    rt: &AdapterRuntime,
    reducer: &RwLock<LutronReducer>,
    effects: Vec<LutronEffect>,
) {
    for effect in effects {
        match effect {
            LutronEffect::MountThing {
                path,
                emitted,
                accepted,
            } => {
                let emitted_schemas: Vec<SchemaName> =
                    emitted.into_iter().map(schema_name).collect();
                let accepted_schemas: Vec<SchemaName> =
                    accepted.into_iter().map(schema_name).collect();
                if rt.thing(&path).is_some() {
                    continue;
                }
                if let Err(err) = rt.mount_thing(&path, emitted_schemas, accepted_schemas) {
                    tracing::warn!(
                        path = %path,
                        error = %err,
                        "failed to mount a discovered LEAP Thing; continuing discovery"
                    );
                    let mut guard = reducer.write();
                    guard.reduce(LutronInput::Forget { path });
                }
            }
            other => {
                tracing::debug!(
                    effect = ?other,
                    "ignoring an unexpected reducer effect during discovery"
                );
            }
        }
    }
}

/// Emits every projected fact on the Thing mounted at its path, through the ordered path.
fn perform_facts(rt: &AdapterRuntime, words: &LastWord, effects: Vec<LutronEffect>) {
    for effect in effects {
        match effect {
            LutronEffect::EmitFact { path, fact } => match rt.thing(&path) {
                Some(handle) => {
                    let (schema, payload) = match &fact {
                        LutronFact::Switch(state) => {
                            (SwitchState::schema_name(), serde_json::to_value(state))
                        }
                        LutronFact::Brightness(state) => {
                            (BrightnessState::schema_name(), serde_json::to_value(state))
                        }
                        LutronFact::Occupancy(state) => {
                            (OccupancyState::schema_name(), serde_json::to_value(state))
                        }
                    };
                    let payload = payload.unwrap_or_default();
                    words.device_said(handle.path().as_str(), schema.as_str(), &payload, || {
                        emit_fact(&handle, &fact)
                    });
                }
                None => tracing::debug!(
                    path = %path,
                    "no mounted Thing for a projected LEAP fact; skipping"
                ),
            },
            other => {
                tracing::debug!(
                    effect = ?other,
                    "ignoring an unexpected reducer effect for a status projection"
                );
            }
        }
    }
}

fn emit_fact(handle: &ThingHandle, fact: &LutronFact) {
    match fact {
        LutronFact::Switch(state) => {
            let _ = handle.emit_typed(state);
        }
        LutronFact::Brightness(state) => {
            let _ = handle.emit_typed(state);
        }
        LutronFact::Occupancy(state) => {
            let _ = handle.emit_typed(state);
        }
    }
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
    reducer: Arc<RwLock<LutronReducer>>,
    words: Arc<LastWord>,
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
            if let Err(err) = sync_bridge(&client, &rt, &reducer, &words).await {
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
    reducer: &RwLock<LutronReducer>,
    words: &LastWord,
) -> SdkResult<()> {
    let areas_msg = leap_read(client, AREA_URL).await?;
    let devices_msg = leap_read(client, DEVICE_URL).await?;
    let zones_msg = leap_read(client, ZONE_URL).await?;
    let occupancy_msg = leap_read(client, OCCUPANCY_GROUP_URL).await?;
    // A 2xx reply with no Body is a failed sync, not an empty bridge: parsing it would yield
    // empty collections, and a topology input is a full snapshot, so the whole model would be
    // wiped until the next reconnect. Keep the previous model and let the sync loop retry.
    require_body(&areas_msg, AREA_URL)?;
    require_body(&devices_msg, DEVICE_URL)?;
    require_body(&zones_msg, ZONE_URL)?;
    require_body(&occupancy_msg, OCCUPANCY_GROUP_URL)?;

    let areas: AreasBody = areas_msg.parse_body()?;
    let devices: DevicesBody = devices_msg.parse_body()?;
    let zones: ZonesBody = zones_msg.parse_body()?;
    let occupancy_groups: OccupancyGroupsBody = occupancy_msg.parse_body()?;

    tracing::debug!(
        areas = areas.areas.len(),
        devices = devices.devices.len(),
        zones = zones.zones.len(),
        occupancy_groups = occupancy_groups.occupancy_groups.len(),
        "LEAP discovery completed"
    );

    let effects = {
        let mut guard = reducer.write();
        guard.reduce(LutronInput::Topology {
            areas,
            devices,
            zones,
            occupancy_groups,
        })
    };
    perform_mounts(rt, reducer, effects);

    let zone_sub = leap_subscribe(client, ZONE_STATUS_URL).await?;
    let effects = {
        let mut guard = reducer.write();
        guard.reduce(LutronInput::ZoneStatusBody {
            body: zone_sub.body,
        })
    };
    perform_facts(rt, words, effects);

    let occ_sub = leap_subscribe(client, OCCUPANCY_GROUP_STATUS_URL).await?;
    let effects = {
        let mut guard = reducer.write();
        guard.reduce(LutronInput::OccupancyStatusBody { body: occ_sub.body })
    };
    perform_facts(rt, words, effects);

    Ok(())
}

async fn leap_read(client: &TcpJsonClient, url: &str) -> SdkResult<LeapMessage> {
    let raw = client
        .request(LeapMessage::read_request(url).to_value()?)
        .await?;
    let msg = crate::pure_codec::decode_leap_frame(&raw)?;
    msg.check_status()?;
    Ok(msg)
}

/// Rejects a discovery reply that carries no body at all, so an empty snapshot can never be
/// mistaken for a bridge with no zones.
fn require_body(msg: &LeapMessage, url: &str) -> SdkResult<()> {
    if msg.body.is_none() {
        return Err(SdkError::Protocol(format!(
            "LEAP discovery reply for '{url}' carried no body"
        )));
    }
    Ok(())
}

async fn leap_subscribe(client: &TcpJsonClient, url: &str) -> SdkResult<LeapMessage> {
    let raw = client
        .request(LeapMessage::subscribe_request(url).to_value()?)
        .await?;
    let msg = crate::pure_codec::decode_leap_frame(&raw)?;
    msg.check_status()?;
    Ok(msg)
}

async fn run_notification_loop(
    mut notifs: mpsc::Receiver<serde_json::Value>,
    reducer: Arc<RwLock<LutronReducer>>,
    rt: AdapterRuntime,
    mut shutdown: watch::Receiver<bool>,
    words: Arc<LastWord>,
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
                match pure_codec::decode_leap_frame(&val) {
                    Ok(message) => {
                        let effects = {
                            let mut guard = reducer.write();
                            guard.reduce(LutronInput::PushMessage { message })
                        };
                        perform_facts(&rt, &words, effects);
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "ignoring unrecognized LEAP push frame");
                    }
                }
            }
        }
    }
}
