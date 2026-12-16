//! Lutron Caseta LEAP Adapter built on `wrath-adapter-sdk` (`AdapterApp` + `TcpJsonClient`).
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

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use wrath_adapter_sdk::schemas::{self, BrightnessState, OccupancyState, SwitchState, TypedSchema};
use wrath_adapter_sdk::tcp_json::{
    StreamConnector, TcpJsonClient, TcpJsonConfig, TlsConnector, TlsConnectorConfig,
    DEFAULT_MAX_JSON_LINE_BYTES,
};
use wrath_adapter_sdk::wrath_core::SchemaName;
use wrath_adapter_sdk::{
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

    /// Canonical Wrath Path for a discovered LEAP zone ID.
    pub fn zone_path(&self, zone_id: &str) -> String {
        pure_codec::zone_path(&self.owned_prefix, zone_id)
    }

    /// Canonical Wrath Path for a discovered LEAP occupancy group ID.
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

/// Builds the mutual-TLS [`TlsConnector`] used by [`build_lutron_tls_adapter`].
///
/// The manifest's declared `egress_cidrs` are attached to the TLS config as an [`EgressPolicy`],
/// so the policy declared to the Wrath core and the policy enforced on the actual TLS dial are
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

    let (topology, switches) = watch::channel(Arc::new(LutronReducer::new(
        config.owned_prefix.clone(),
        config.friendly_paths,
    )));
    let brightness = switches.clone();
    let (client_slot, sw_client) = watch::channel(None);
    let br_client = sw_client.clone();
    let words = Arc::new(LastWord::new());
    let sw_words = Arc::clone(&words);
    let br_words = Arc::clone(&words);
    let run_cfg = config.clone();

    let app = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
        .egress_local_only(config.egress_cidrs)
        .bidirectional_typed_schema::<SwitchState>()
        .bidirectional_typed_schema::<BrightnessState>()
        .emit_typed_schema::<OccupancyState>()
        .on_request_typed::<SwitchState, _, _>(&zone_glob, move |req, desired| {
            let snapshot = switches.borrow().clone();
            let effects =
                pure_codec::plan_switch(snapshot.state(), req.path().as_str(), desired.on);
            execute_command(
                req,
                sw_client.borrow().clone(),
                Arc::clone(&sw_words),
                effects,
            )
        })?
        .on_request_typed::<BrightnessState, _, _>(&zone_glob, move |req, desired| {
            let snapshot = brightness.borrow().clone();
            let effects =
                pure_codec::plan_brightness(snapshot.state(), req.path().as_str(), desired.level);
            execute_command(
                req,
                br_client.borrow().clone(),
                Arc::clone(&br_words),
                effects,
            )
        })?
        .on_run(move |rt| {
            let connector = connector.clone();
            let topology = topology.clone();
            let client_slot = client_slot.clone();
            let words = Arc::clone(&words);
            let cfg = run_cfg.clone();
            async move {
                let snapshots = topology.subscribe();
                let sync_rt = rt.clone();
                let sync_words = Arc::clone(&words);
                let tcp_cfg = TcpJsonConfig::default()
                    .with_tag_field("Header.ClientTag")
                    .with_max_line_bytes(cfg.max_line_bytes)
                    .with_request_timeout(cfg.request_timeout)
                    .with_keepalive(
                        cfg.keepalive_interval,
                        LeapMessage::ping_request().to_value()?,
                    )
                    .with_backoff(cfg.initial_backoff, cfg.max_backoff)
                    .with_connection_report(rt.connection_report())
                    .on_connect(move |client, generation| {
                        run_sync_loop(
                            client,
                            generation,
                            sync_rt.clone(),
                            topology.clone(),
                            Arc::clone(&sync_words),
                        )
                    });

                let (client, notifs) = TcpJsonClient::spawn(connector, tcp_cfg, rt.shutdown());
                client_slot.send_replace(Some(client));
                run_notification_loop(notifs, snapshots, rt.clone(), rt.shutdown(), words).await;
                client_slot.send_replace(None);
                Ok(())
            }
        })
        .build()?;

    Ok(Arc::new(app))
}

async fn execute_command(
    req: RequestContext,
    client: Option<TcpJsonClient>,
    words: Arc<LastWord>,
    effects: Vec<LutronEffect>,
) -> SdkResult<HandlerResponse> {
    let (message, command) = send_plan(effects)?;
    let client = client.filter(TcpJsonClient::is_connected).ok_or_else(|| {
        SdkError::Disconnected("LEAP bridge is currently disconnected".to_owned())
    })?;
    let sent = words.command_started(req.path().as_str());
    let raw = client.request(message.to_value()?).await?;
    let reply = pure_codec::decode_leap_frame(&raw)?;
    respond(
        &req,
        &words,
        sent,
        pure_codec::project_reply(&command, &reply),
    )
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
fn perform_mounts(rt: &AdapterRuntime, reducer: &mut LutronReducer, effects: Vec<LutronEffect>) {
    for effect in effects {
        match effect {
            LutronEffect::UnmountThing { path } => {
                if let Some(thing) = rt.thing(&path) {
                    if let Err(err) = rt.ctx().unmount_owned(thing.path()) {
                        tracing::warn!(%path, error = %err, "could not unmount a removed Lutron device");
                    }
                }
            }
            LutronEffect::MountThing {
                path,
                emitted,
                accepted,
            } => {
                let emitted_schemas: Vec<SchemaName> =
                    emitted.into_iter().map(schema_name).collect();
                let accepted_schemas: Vec<SchemaName> =
                    accepted.into_iter().map(schema_name).collect();
                // The runtime caches the previous Thing even after a core unmount.
                // Its idempotent mount also restores a returning path.
                if let Err(err) = rt.mount_thing(&path, emitted_schemas, accepted_schemas) {
                    tracing::warn!(
                        path = %path,
                        error = %err,
                        "Could not add a Lutron device it found; looking for the rest"
                    );
                    reducer.reduce(LutronInput::Forget { path });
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

/// The SDK binds the client to this generation and cancels the whole hook on
/// disconnect or shutdown, including any request or backoff sleep in progress.
async fn run_sync_loop(
    client: TcpJsonClient,
    generation: u64,
    rt: AdapterRuntime,
    topology: watch::Sender<Arc<LutronReducer>>,
    words: Arc<LastWord>,
) -> SdkResult<()> {
    let mut delay = Duration::from_secs(2);
    while let Err(err) = sync_bridge(&client, &rt, &topology, &words).await {
        tracing::warn!(
            generation,
            error = %err,
            retry_secs = delay.as_secs(),
            "LEAP discovery/subscription sync failed; retrying"
        );
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(60));
    }
    Ok(())
}

async fn sync_bridge(
    client: &TcpJsonClient,
    rt: &AdapterRuntime,
    topology: &watch::Sender<Arc<LutronReducer>>,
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

    // Only discovery mutates the topology. Publish it after failed mounts have
    // been forgotten, before projecting any initial statuses or push frames.
    let mut reducer = topology.borrow().as_ref().clone();
    let effects = reducer.reduce(LutronInput::Topology {
        areas,
        devices,
        zones,
        occupancy_groups,
    });
    perform_mounts(rt, &mut reducer, effects);
    let snapshot = Arc::new(reducer);
    topology.send_replace(Arc::clone(&snapshot));

    let zone_sub = leap_subscribe(client, ZONE_STATUS_URL).await?;
    let effects = pure_codec::project_zone_statuses(snapshot.state(), zone_sub.body.as_ref());
    perform_facts(rt, words, effects);

    let occ_sub = leap_subscribe(client, OCCUPANCY_GROUP_STATUS_URL).await?;
    let effects = pure_codec::project_occupancy_statuses(snapshot.state(), occ_sub.body.as_ref());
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
    snapshots: watch::Receiver<Arc<LutronReducer>>,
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
                        let snapshot = snapshots.borrow().clone();
                        let effects = pure_codec::project_push(snapshot.state(), &message);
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

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_adapter_sdk::wrath_core::Path;

    #[tokio::test]
    async fn reconnect_removes_missing_things_and_can_mount_them_again() {
        let harness = wrath_adapter_sdk::TestHarness::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let app = AdapterApp::builder("test", "/test")
            .unwrap()
            .emit_typed_schema::<SwitchState>()
            .emit_typed_schema::<BrightnessState>()
            .emit_typed_schema::<OccupancyState>()
            .on_init(move |rt| {
                tx.try_send(rt).unwrap();
                async { Ok(()) }
            })
            .build()
            .unwrap();
        harness.mount_app(Arc::new(app)).await.unwrap();
        let rt = rx.recv().await.unwrap();
        let mut reducer = LutronReducer::new("/test", false);
        let mut sync = |complete: bool| {
            let mut zones: ZonesBody = serde_json::from_str(
                r#"{"Zones":[{"href":"/zone/1","ControlType":"Dimmed"},{"href":"/zone/2","ControlType":"Switched"}]}"#,
            ).unwrap();
            let mut occupancy_groups: OccupancyGroupsBody =
                serde_json::from_str(r#"{"OccupancyGroups":[{"href":"/occupancygroup/1"}]}"#)
                    .unwrap();
            if !complete {
                zones.zones.pop();
                occupancy_groups.occupancy_groups.clear();
            }
            let effects = reducer.reduce(LutronInput::Topology {
                areas: AreasBody::default(),
                devices: DevicesBody::default(),
                zones,
                occupancy_groups,
            });
            perform_mounts(&rt, &mut reducer, effects);
        };
        let resolve = |path| harness.bus().paths().resolve(&Path::new(path).unwrap());
        sync(true);
        let kept = resolve("/test/zone/1").unwrap();
        let removed = resolve("/test/occupancy/1").unwrap();
        rt.thing("/test/occupancy/1")
            .unwrap()
            .emit_typed(&OccupancyState { occupied: true })
            .unwrap();
        assert!(resolve("/test/zone/2").is_some());
        sync(false);
        assert_eq!(resolve("/test/zone/1"), Some(kept));
        assert!(resolve("/test/zone/2").is_none());
        assert!(resolve("/test/occupancy/1").is_none());
        assert!(harness
            .bus()
            .retained_event(removed, &schemas::occupancy())
            .is_none());
        sync(true);
        assert!(resolve("/test/zone/2").is_some());
        assert_eq!(
            resolve("/test/occupancy/1"),
            Some(rt.thing("/test/occupancy/1").unwrap().id())
        );
        harness.shutdown();
    }
}
