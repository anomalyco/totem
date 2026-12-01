//! HAP-IP HTTP/1.1 + `EVENT/1.0` TCP server over plaintext pairing and
//! ChaCha20-Poly1305 encrypted HAP sessions.
//!
//! Hardened against LAN DoS and stale-session authorization bugs:
//! - Bounded concurrent TCP connection cap via `tokio::sync::Semaphore`
//! - Unverified handshake timeout & encrypted session idle timeout
//! - TTL-bounded global Pair-Setup lease + `spawn_blocking` SRP modpows
//! - Per-request `PairingStore::get_pairing` authorization re-check on every verified request
//! - Infallible per-connection `CancellationToken` revocation closing all sessions of a removed controller
//! - Rate-limited unauthenticated `POST /identify`

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio_util::sync::CancellationToken;
use totem_core::{
    AdapterContext, CoreError, CorrelationId, Event, EventKind, GrantTarget, Origin, Path,
    PathGlob, RejectionReason, SchemaName, SchemaPattern, ThingId, ThingRecord,
};
use tracing::{debug, warn};
use uuid::Uuid;

use crate::http::{encode_hap_event, try_parse_request, HapHttpRequest, HapHttpResponse};
use crate::mapper::{BridgeMapper, BridgeMetadata, HapStatus, ProjectionRegistry, WriteResolution};
use crate::mdns::{Advertiser, HapServiceAdvertisement, HAP_CATEGORY_BRIDGE};
use crate::pairing::{
    handle_pairings, PairSetupState, PairVerifyState, SessionKeys, VerifiedController,
};
use crate::session::{HapFrameReader, HapFrameWriter};
use crate::store::PairingStore;
use crate::tlv8::{TlvErrorCode, TlvList, TlvTag};

/// Default maximum concurrent TCP connections accepted by the HAP-IP server.
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// Default maximum time an unverified connection may remain in plaintext/handshake mode.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default idle read timeout for verified encrypted HAP sessions.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default TTL on the global Pair-Setup lease so a stalled client cannot DoS pairing.
pub const DEFAULT_PAIR_SETUP_LEASE_TTL: Duration = Duration::from_secs(30);

/// Default cooldown between unauthenticated `POST /identify` invocations.
pub const DEFAULT_IDENTIFY_COOLDOWN: Duration = Duration::from_secs(5);

/// Configuration for the HomeKit HAP-IP Bridge server.
#[derive(Debug, Clone)]
pub struct HomeKitBridgeConfig {
    /// Human-readable bridge name shown in Apple Home and mDNS.
    pub bridge_name: String,
    /// Bonjour hostname advertised in SRV records (e.g. `"totem-bridge.local."`).
    pub host_name: String,
    /// Model string advertised in Accessory Information and mDNS `md`.
    pub model: String,
    /// Optional 4-character alphanumeric Setup ID for mDNS Setup Hash (`sh`).
    pub setup_id: Option<String>,
    /// Totem path glob defining which Things this bridge observes and controls.
    /// Defaults to the narrow `/rooms/**` subtree (not global `/**`).
    pub scope: PathGlob,
    /// Request deadline in milliseconds when translating Apple Home writes to Totem Requests.
    pub request_deadline_ms: u64,
    /// Maximum concurrent HAP-IP TCP connections accepted by the bridge.
    pub max_connections: usize,
    /// Maximum duration an unverified connection may spend before completing Pair-Verify.
    pub handshake_timeout: Duration,
    /// Idle read timeout for established encrypted sessions.
    pub idle_timeout: Duration,
    /// Maximum time one connection may hold the global Pair-Setup lease.
    pub pair_setup_lease_ttl: Duration,
    /// Minimum cooldown between unauthenticated `POST /identify` calls when unpaired.
    pub identify_cooldown: Duration,
}

impl Default for HomeKitBridgeConfig {
    fn default() -> Self {
        Self {
            bridge_name: "Totem Bridge".to_string(),
            host_name: "totem-bridge.local.".to_string(),
            model: "Totem-Bridge".to_string(),
            setup_id: Some("TOTM".to_string()),
            scope: PathGlob::new("/rooms/**").expect("static default scope valid"),
            request_deadline_ms: 5_000,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            pair_setup_lease_ttl: DEFAULT_PAIR_SETUP_LEASE_TTL,
            identify_cooldown: DEFAULT_IDENTIFY_COOLDOWN,
        }
    }
}

struct EventSubscriber {
    controller_id: Vec<u8>,
    watched: HashSet<(u64, u64)>,
    tx: mpsc::Sender<OutboundCommand>,
    cancel: CancellationToken,
}

enum OutboundCommand {
    Send(Vec<u8>),
    Close,
}

struct PairSetupLeaseEntry {
    owner: Uuid,
    acquired_at: Instant,
}

type CharacteristicUpdate = (u64, u64, Value);
type BroadcastTarget = (mpsc::Sender<OutboundCommand>, Vec<CharacteristicUpdate>);

/// Shared runtime state for the HAP-IP Bridge server.
pub(crate) struct BridgeState {
    pub(crate) ctx: AdapterContext,
    pub(crate) config: HomeKitBridgeConfig,
    pub(crate) store: Arc<dyn PairingStore>,
    pub(crate) advertiser: Arc<dyn Advertiser>,
    pub(crate) mapper: RwLock<BridgeMapper>,
    pub(crate) bridge_thing_id: RwLock<Option<ThingId>>,
    pub(crate) failed_pair_attempts: AtomicU32,
    pair_setup_lease: Mutex<Option<PairSetupLeaseEntry>>,
    last_unpaired_identify: Mutex<Option<Instant>>,
    pub(crate) bound_port: AtomicU16,
    subscribers: RwLock<HashMap<Uuid, EventSubscriber>>,
    /// Tracks originating HAP connection per in-flight Totem Request so responses
    /// are never echoed back as `EVENT/1.0` to the writing controller (HAP R2 Section 6.8).
    in_flight_originators: RwLock<HashMap<CorrelationId, Uuid>>,
}

impl BridgeState {
    pub(crate) fn new(
        ctx: AdapterContext,
        config: HomeKitBridgeConfig,
        store: Arc<dyn PairingStore>,
        advertiser: Arc<dyn Advertiser>,
        registry: ProjectionRegistry,
    ) -> Arc<Self> {
        let identity = store.bridge_identity();
        let metadata = BridgeMetadata {
            name: config.bridge_name.clone(),
            manufacturer: "Totem".to_string(),
            model: config.model.clone(),
            serial_number: identity.pairing_id,
            firmware_revision: env!("CARGO_PKG_VERSION").to_string(),
        };
        let mapper = BridgeMapper::with_store(metadata, registry, Arc::clone(&store));
        Arc::new(Self {
            ctx,
            config,
            store,
            advertiser,
            mapper: RwLock::new(mapper),
            bridge_thing_id: RwLock::new(None),
            failed_pair_attempts: AtomicU32::new(0),
            pair_setup_lease: Mutex::new(None),
            last_unpaired_identify: Mutex::new(None),
            bound_port: AtomicU16::new(0),
            subscribers: RwLock::new(HashMap::new()),
            in_flight_originators: RwLock::new(HashMap::new()),
        })
    }

    /// Queries visible Totem Things strictly via `AdapterContext::mint_stream_token` +
    /// `AdapterContext::open_session` + `PrincipalSession::list_paths`.
    pub(crate) fn list_visible_things(&self) -> Vec<ThingRecord> {
        let Ok(token) = self.ctx.mint_stream_token(
            GrantTarget::PathGlob(self.config.scope.clone()),
            SchemaPattern::Any,
            60,
        ) else {
            return Vec::new();
        };
        let Ok(session) = self.ctx.open_session(&token) else {
            return Vec::new();
        };
        session.list_paths().unwrap_or_default()
    }

    /// Refreshes the dynamic Thing -> HAP mapping and bumps mDNS `c#` if topology changed.
    pub(crate) async fn refresh_accessories(&self) {
        let visible = self.list_visible_things();
        let changed = self.mapper.write().sync_things(&visible);
        if changed {
            self.store.bump_config_number();
            self.publish_advertisement().await;
        }
    }

    /// Builds and publishes the current `_hap._tcp` mDNS TXT advertisement.
    pub(crate) async fn publish_advertisement(&self) {
        let identity = self.store.bridge_identity();
        let ad = HapServiceAdvertisement {
            instance_name: self.config.bridge_name.clone(),
            host_name: self.config.host_name.clone(),
            port: self.bound_port.load(Ordering::Relaxed),
            device_id: identity.pairing_id,
            model: self.config.model.clone(),
            config_number: identity.config_number,
            state_number: 1,
            feature_flags: 0,
            status_flags: if self.store.is_paired() { 0 } else { 1 },
            category_id: HAP_CATEGORY_BRIDGE,
            protocol_version: "1.1".to_string(),
            setup_id: self.config.setup_id.clone(),
        };
        if let Err(err) = self.advertiser.publish(ad).await {
            warn!(error = %err, "failed to publish HAP mDNS advertisement");
        }
    }

    /// Handles an incoming Totem Event from the bus subscription: updates mapped
    /// characteristics and pushes encrypted `EVENT/1.0` frames to subscribed controllers.
    pub(crate) async fn handle_bus_event(&self, event: &Event) {
        let exclude_conn = match event.kind {
            EventKind::Fact => None,
            EventKind::Response { correlation_id } => {
                self.in_flight_originators.read().get(&correlation_id).copied()
            }
            _ => return,
        };

        // If the Thing is newly mounted and not yet in the mapper, refresh first.
        if self.mapper.read().aid_for_thing(event.thing_id).is_none() {
            self.refresh_accessories().await;
        }

        let updates = self
            .mapper
            .write()
            .apply_totem_event(event.thing_id, &event.schema, &event.payload);

        if updates.is_empty() {
            return;
        }

        self.broadcast_characteristic_updates(&updates, exclude_conn);
    }

    fn broadcast_characteristic_updates(
        &self,
        updates: &[CharacteristicUpdate],
        exclude_conn: Option<Uuid>,
    ) {
        let targets: Vec<BroadcastTarget> = {
            let guard = self.subscribers.read();
            guard
                .iter()
                .filter(|(&cid, _)| exclude_conn != Some(cid))
                .filter_map(|(_, sub)| {
                    let matched: Vec<CharacteristicUpdate> = updates
                        .iter()
                        .filter(|(aid, iid, _)| sub.watched.contains(&(*aid, *iid)))
                        .cloned()
                        .collect();
                    if matched.is_empty() {
                        None
                    } else {
                        Some((sub.tx.clone(), matched))
                    }
                })
                .collect()
        };

        for (tx, matched) in targets {
            let chars: Vec<Value> = matched
                .into_iter()
                .map(|(aid, iid, value)| json!({ "aid": aid, "iid": iid, "value": value }))
                .collect();
            let frame = encode_hap_event(&json!({ "characteristics": chars }));
            let _ = tx.try_send(OutboundCommand::Send(frame));
        }
    }

    fn register_subscriber(
        &self,
        conn_id: Uuid,
        controller_id: Vec<u8>,
        tx: mpsc::Sender<OutboundCommand>,
        cancel: CancellationToken,
    ) {
        self.subscribers.write().insert(
            conn_id,
            EventSubscriber {
                controller_id,
                watched: HashSet::new(),
                tx,
                cancel,
            },
        );
    }

    fn unregister_subscriber(&self, conn_id: Uuid) {
        self.subscribers.write().remove(&conn_id);
    }

    fn set_subscription(&self, conn_id: Uuid, aid: u64, iid: u64, enabled: bool) {
        if let Some(sub) = self.subscribers.write().get_mut(&conn_id) {
            if enabled {
                sub.watched.insert((aid, iid));
            } else {
                sub.watched.remove(&(aid, iid));
            }
        }
    }

    /// Immediately cancels every active session belonging to `controller_id`
    /// (except `except_conn`, allowing the caller to flush its own M2 response first).
    fn disconnect_controller_except(&self, controller_id: &[u8], except_conn: Option<Uuid>) {
        let to_cancel: Vec<CancellationToken> = {
            let mut guard = self.subscribers.write();
            let mut tokens = Vec::new();
            guard.retain(|&cid, sub| {
                if sub.controller_id.as_slice() == controller_id && except_conn != Some(cid) {
                    tokens.push(sub.cancel.clone());
                    false
                } else {
                    true
                }
            });
            tokens
        };
        for token in to_cancel {
            token.cancel();
        }
    }

    /// Attempts to acquire or renew the TTL-bounded global Pair-Setup lease for `owner`.
    fn try_acquire_pair_setup_lease(&self, owner: Uuid) -> bool {
        let now = Instant::now();
        let ttl = self.config.pair_setup_lease_ttl;
        let mut guard = self.pair_setup_lease.lock();
        match guard.as_mut() {
            None => {
                *guard = Some(PairSetupLeaseEntry {
                    owner,
                    acquired_at: now,
                });
                true
            }
            Some(entry) if entry.owner == owner => {
                if now.saturating_duration_since(entry.acquired_at) >= ttl {
                    *guard = None;
                    false
                } else {
                    true
                }
            }
            Some(entry) if now.saturating_duration_since(entry.acquired_at) >= ttl => {
                *guard = Some(PairSetupLeaseEntry {
                    owner,
                    acquired_at: now,
                });
                true
            }
            Some(_) => false,
        }
    }

    fn release_pair_setup_lease(&self, owner: Uuid) {
        let mut guard = self.pair_setup_lease.lock();
        if guard.as_ref().is_some_and(|e| e.owner == owner) {
            *guard = None;
        }
    }

    /// Checks and updates the cooldown window for unauthenticated `POST /identify`.
    fn allow_unpaired_identify(&self) -> bool {
        let now = Instant::now();
        let cooldown = self.config.identify_cooldown;
        let mut guard = self.last_unpaired_identify.lock();
        if let Some(last) = *guard {
            if now.saturating_duration_since(last) < cooldown {
                return false;
            }
        }
        *guard = Some(now);
        true
    }

    fn emit_identify_event(&self, aid: u64, thing_id: Option<ThingId>) {
        let Some(bridge_tid) = *self.bridge_thing_id.read() else {
            return;
        };
        let Ok(path) = Path::new("/adapters/homekit/bridge") else {
            return;
        };
        let Ok(schema) = SchemaName::parse("homekit.identify@1") else {
            return;
        };
        let payload = json!({
            "aid": aid,
            "target_thing_id": thing_id,
        });
        // Always stamp Adapter origin (never forge Origin::Human from LAN inputs).
        let event = Event::fact(
            bridge_tid,
            path,
            schema,
            payload,
            self.ctx.principal().clone(),
            Origin::Adapter,
        );
        let _ = self.ctx.emit(event);
    }
}

/// Runs the TCP accept loop with bounded concurrency until `shutdown` signals `true`.
pub(crate) async fn serve_hap_listener(
    listener: TcpListener,
    state: Arc<BridgeState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let conn_limiter = Arc::new(Semaphore::new(state.config.max_connections.max(1)));

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let Ok(permit) = Arc::clone(&conn_limiter).try_acquire_owned() else {
                            warn!(%peer, max = state.config.max_connections, "HAP-IP connection cap reached; rejecting peer");
                            drop(stream);
                            continue;
                        };
                        debug!(%peer, "accepted HAP-IP TCP connection");
                        let conn_state = Arc::clone(&state);
                        let conn_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_connection(stream, conn_state, conn_shutdown).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "HAP-IP accept error");
                    }
                }
            }
        }
    }
}

/// RAII lease ensuring `BridgeState::pair_setup_lease` is released if a connection drops mid-pairing.
struct PairSetupLease {
    state: Arc<BridgeState>,
    owner: Uuid,
    held: bool,
}

impl PairSetupLease {
    fn new(state: Arc<BridgeState>) -> Self {
        Self {
            state,
            owner: Uuid::now_v7(),
            held: false,
        }
    }

    fn try_acquire(&mut self) -> bool {
        let ok = self.state.try_acquire_pair_setup_lease(self.owner);
        self.held = ok;
        ok
    }

    fn release(&mut self) {
        if self.held {
            self.state.release_pair_setup_lease(self.owner);
            self.held = false;
        }
    }
}

impl Drop for PairSetupLease {
    fn drop(&mut self) {
        self.release();
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<BridgeState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut read_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let mut pair_setup = PairSetupState::new();
    let mut pair_setup_lease = PairSetupLease::new(Arc::clone(&state));
    let mut pair_verify = PairVerifyState::new();
    let handshake_deadline = tokio::time::Instant::now() + state.config.handshake_timeout;

    // Phase 1: Plaintext HAP HTTP/1.1 (/pair-setup, /pair-verify, unpaired /identify),
    // strictly bounded by `handshake_timeout` to prevent unauthenticated slowloris/idle DoS.
    let upgraded: Option<(VerifiedController, SessionKeys)> = loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            _ = tokio::time::sleep_until(handshake_deadline) => {
                debug!("HAP-IP unverified connection timed out during handshake");
                return;
            }
            read_res = stream.read(&mut tmp) => {
                match read_res {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        read_buf.extend_from_slice(&tmp[..n]);
                        match process_plaintext_buffer(
                            &mut read_buf,
                            &mut stream,
                            &state,
                            &mut pair_setup,
                            &mut pair_setup_lease,
                            &mut pair_verify,
                        ).await {
                            PlaintextStep::Continue => {}
                            PlaintextStep::Upgrade(verified) => break Some(verified),
                            PlaintextStep::Close => return,
                        }
                    }
                }
            }
        }
    };

    pair_setup_lease.release();

    let Some((controller, session_keys)) = upgraded else {
        return;
    };

    // Phase 2: Encrypted ChaCha20-Poly1305 HAP session with serialized outbound writer
    // and infallible `CancellationToken` revocation.
    let conn_id = Uuid::now_v7();
    let conn_cancel = CancellationToken::new();
    let (mut read_half, mut write_half) = stream.into_split();
    let mut frame_reader = HapFrameReader::new(session_keys.controller_to_accessory);
    let mut frame_writer = HapFrameWriter::new(session_keys.accessory_to_controller);

    let (out_tx, mut out_rx) = mpsc::channel::<OutboundCommand>(64);
    state.register_subscriber(
        conn_id,
        controller.id.clone(),
        out_tx.clone(),
        conn_cancel.clone(),
    );

    // Double-check controller wasn't removed in the narrow window between Pair-Verify M4
    // and subscriber registration.
    if state.store.get_pairing(&controller.id).is_none() {
        state.unregister_subscriber(conn_id);
        conn_cancel.cancel();
        let _ = write_half.shutdown().await;
        return;
    }

    let writer_cancel = conn_cancel.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = writer_cancel.cancelled() => {
                    let _ = write_half.shutdown().await;
                    break;
                }
                maybe_cmd = out_rx.recv() => {
                    match maybe_cmd {
                        Some(OutboundCommand::Send(plain_bytes)) => {
                            if frame_writer
                                .write_encrypted(&mut write_half, &plain_bytes)
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Some(OutboundCommand::Close) | None => {
                            let _ = write_half.shutdown().await;
                            break;
                        }
                    }
                }
            }
        }
    });

    read_buf.clear();

    loop {
        let idle_timeout = state.config.idle_timeout;
        tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => {
                break;
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            frame_res = tokio::time::timeout(idle_timeout, frame_reader.read_frame(&mut read_half)) => {
                match frame_res {
                    Ok(Ok(Some(plaintext))) => {
                        read_buf.extend_from_slice(&plaintext);
                        loop {
                            match try_parse_request(&mut read_buf) {
                                Ok(Some(req)) => {
                                    // Re-verify pairing & live permissions on EVERY request so
                                    // removed controllers can NEVER issue another command.
                                    let Some(live_pairing) = state.store.get_pairing(&controller.id) else {
                                        debug!("rejecting request from removed controller and closing session");
                                        state.unregister_subscriber(conn_id);
                                        conn_cancel.cancel();
                                        let _ = writer_task.await;
                                        return;
                                    };
                                    let live_controller = VerifiedController {
                                        id: live_pairing.id,
                                        permissions: live_pairing.permissions,
                                    };

                                    let (resp, close_after) = handle_verified_request(
                                        req,
                                        conn_id,
                                        &live_controller,
                                        &state,
                                    )
                                    .await;
                                    if out_tx
                                        .send(OutboundCommand::Send(resp.encode()))
                                        .await
                                        .is_err()
                                    {
                                        state.unregister_subscriber(conn_id);
                                        conn_cancel.cancel();
                                        let _ = writer_task.await;
                                        return;
                                    }
                                    if close_after {
                                        state.unregister_subscriber(conn_id);
                                        let _ = out_tx.send(OutboundCommand::Close).await;
                                        let _ = writer_task.await;
                                        return;
                                    }
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    warn!(error = %err, "malformed encrypted HAP HTTP request");
                                    state.unregister_subscriber(conn_id);
                                    conn_cancel.cancel();
                                    let _ = writer_task.await;
                                    return;
                                }
                            }
                        }
                    }
                    Ok(Ok(None)) | Ok(Err(_)) | Err(_) => break,
                }
            }
        }
    }

    state.unregister_subscriber(conn_id);
    conn_cancel.cancel();
    let _ = writer_task.await;
}

enum PlaintextStep {
    Continue,
    Upgrade((VerifiedController, SessionKeys)),
    Close,
}

async fn process_plaintext_buffer(
    read_buf: &mut Vec<u8>,
    stream: &mut TcpStream,
    state: &BridgeState,
    pair_setup: &mut PairSetupState,
    pair_setup_lease: &mut PairSetupLease,
    pair_verify: &mut PairVerifyState,
) -> PlaintextStep {
    loop {
        match try_parse_request(read_buf) {
            Ok(Some(req)) => {
                let (resp, upgrade) = handle_plaintext_request(
                    req,
                    state,
                    pair_setup,
                    pair_setup_lease,
                    pair_verify,
                )
                .await;
                if stream.write_all(&resp.encode()).await.is_err()
                    || stream.flush().await.is_err()
                {
                    return PlaintextStep::Close;
                }
                if let Some(verified) = upgrade {
                    return PlaintextStep::Upgrade(verified);
                }
            }
            Ok(None) => return PlaintextStep::Continue,
            Err(err) => {
                warn!(error = %err, "malformed plaintext HAP HTTP request");
                return PlaintextStep::Close;
            }
        }
    }
}

async fn handle_plaintext_request(
    req: HapHttpRequest,
    state: &BridgeState,
    pair_setup: &mut PairSetupState,
    pair_setup_lease: &mut PairSetupLease,
    pair_verify: &mut PairVerifyState,
) -> (HapHttpResponse, Option<(VerifiedController, SessionKeys)>) {
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/pair-setup") => {
            if !pair_setup_lease.try_acquire() {
                // If our own lease expired mid-handshake, reset local PairSetupState cleanly.
                *pair_setup = PairSetupState::new();
                let mut busy = TlvList::new();
                busy.push_u8(TlvTag::STATE, 0x02)
                    .push_u8(TlvTag::ERROR, TlvErrorCode::Busy as u8);
                return (HapHttpResponse::ok_tlv8(busy.encode()), None);
            }
            let reply = pair_setup
                .handle(
                    &req.body,
                    state.store.as_ref(),
                    &state.failed_pair_attempts,
                )
                .await;
            if !pair_setup.is_active() {
                pair_setup_lease.release();
            }
            if reply.newly_paired {
                state.failed_pair_attempts.store(0, Ordering::Relaxed);
                state.publish_advertisement().await;
            }
            (HapHttpResponse::ok_tlv8(reply.tlv_bytes), None)
        }
        ("POST", "/pair-verify") => {
            let reply = pair_verify.handle(&req.body, state.store.as_ref());
            (HapHttpResponse::ok_tlv8(reply.tlv_bytes), reply.established)
        }
        ("POST", "/identify") => {
            if state.store.is_paired() {
                (
                    HapHttpResponse::bad_request_json(&json!({
                        "status": HapStatus::InsufficientPrivileges.as_i32()
                    })),
                    None,
                )
            } else if !state.allow_unpaired_identify() {
                (HapHttpResponse::too_many_requests(), None)
            } else {
                state.emit_identify_event(1, None);
                (HapHttpResponse::no_content(), None)
            }
        }
        (_, "/accessories" | "/characteristics" | "/pairings") => {
            (HapHttpResponse::connection_auth_required(), None)
        }
        _ => (HapHttpResponse::not_found(), None),
    }
}

async fn handle_verified_request(
    req: HapHttpRequest,
    conn_id: Uuid,
    controller: &VerifiedController,
    state: &BridgeState,
) -> (HapHttpResponse, bool) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/accessories") => {
            state.refresh_accessories().await;
            let payload = state.mapper.read().accessories_json();
            (HapHttpResponse::ok_json(&payload), false)
        }
        ("GET", "/characteristics") => (handle_get_characteristics(&req, state).await, false),
        ("PUT", "/characteristics") => {
            (handle_put_characteristics(&req, conn_id, state).await, false)
        }
        ("POST", "/pairings") => {
            let reply = handle_pairings(&req.body, controller, state.store.as_ref());
            let mut close_self = false;
            for removed_id in &reply.removed_controller_ids {
                if removed_id == &controller.id {
                    close_self = true;
                    // Close all OTHER sessions of this controller immediately; this connection
                    // flushes M2 first and then closes via `close_self = true`.
                    state.disconnect_controller_except(removed_id, Some(conn_id));
                } else {
                    state.disconnect_controller_except(removed_id, None);
                }
            }
            if reply.became_unpaired {
                state.publish_advertisement().await;
            }
            (HapHttpResponse::ok_tlv8(reply.tlv_bytes), close_self)
        }
        ("POST", "/identify") => {
            // HAP R2 Section 6.7.3: POST /identify returns 400 -70401 once paired.
            (
                HapHttpResponse::bad_request_json(&json!({
                    "status": HapStatus::InsufficientPrivileges.as_i32()
                })),
                false,
            )
        }
        _ => (HapHttpResponse::not_found(), false),
    }
}

async fn handle_get_characteristics(
    req: &HapHttpRequest,
    state: &BridgeState,
) -> HapHttpResponse {
    let Some(ids_raw) = req.query.get("id") else {
        return HapHttpResponse::bad_request_json(&json!({
            "status": HapStatus::InvalidValueInRequest.as_i32()
        }));
    };

    state.refresh_accessories().await;

    let mut results = Vec::new();
    let mut any_error = false;

    for pair in ids_raw.split(',') {
        let Some((aid_s, iid_s)) = pair.split_once('.') else {
            return HapHttpResponse::bad_request_json(&json!({
                "status": HapStatus::InvalidValueInRequest.as_i32()
            }));
        };
        let (Ok(aid), Ok(iid)) = (aid_s.parse::<u64>(), iid_s.parse::<u64>()) else {
            return HapHttpResponse::bad_request_json(&json!({
                "status": HapStatus::InvalidValueInRequest.as_i32()
            }));
        };

        match state.mapper.read().read_characteristic(aid, iid) {
            Ok(val) => {
                results.push(json!({
                    "aid": aid,
                    "iid": iid,
                    "value": val,
                    "status": HapStatus::Success.as_i32()
                }));
            }
            Err(status) => {
                any_error = true;
                results.push(json!({
                    "aid": aid,
                    "iid": iid,
                    "status": status.as_i32()
                }));
            }
        }
    }

    if any_error {
        HapHttpResponse::multi_status_json(&json!({ "characteristics": results }))
    } else {
        let clean: Vec<Value> = results
            .into_iter()
            .map(|mut item| {
                if let Some(obj) = item.as_object_mut() {
                    obj.remove("status");
                }
                item
            })
            .collect();
        HapHttpResponse::ok_json(&json!({ "characteristics": clean }))
    }
}

#[derive(Debug, Deserialize)]
struct PutCharacteristicsBody {
    characteristics: Vec<PutCharacteristicItem>,
}

#[derive(Debug, Deserialize)]
struct PutCharacteristicItem {
    aid: u64,
    iid: u64,
    #[serde(default)]
    value: Option<Value>,
    #[serde(default)]
    ev: Option<bool>,
    #[serde(default)]
    r: Option<bool>,
}

async fn handle_put_characteristics(
    req: &HapHttpRequest,
    conn_id: Uuid,
    state: &BridgeState,
) -> HapHttpResponse {
    let Ok(body) = serde_json::from_slice::<PutCharacteristicsBody>(&req.body) else {
        return HapHttpResponse::bad_request_json(&json!({
            "status": HapStatus::InvalidValueInRequest.as_i32()
        }));
    };

    if body.characteristics.is_empty() {
        return HapHttpResponse::bad_request_json(&json!({
            "status": HapStatus::InvalidValueInRequest.as_i32()
        }));
    }

    let mut statuses = Vec::with_capacity(body.characteristics.len());
    let mut any_error = false;
    let mut any_write_response = false;

    for item in body.characteristics {
        let mut item_status = HapStatus::Success;
        let mut response_val: Option<Value> = None;

        // 1. Handle EVENT/1.0 notification subscription toggle (`ev`).
        if let Some(ev_enabled) = item.ev {
            match state.mapper.read().supports_events(item.aid, item.iid) {
                Ok(true) => {
                    state.set_subscription(conn_id, item.aid, item.iid, ev_enabled);
                }
                Ok(false) => {
                    item_status = HapStatus::NotificationNotSupported;
                }
                Err(status) => {
                    item_status = status;
                }
            }
        }

        // 2. Handle characteristic value write -> correlated Totem Request event!
        if item_status == HapStatus::Success {
            if let Some(val) = item.value {
                let resolution = state.mapper.read().resolve_write(item.aid, item.iid, &val);
                match resolution {
                    WriteResolution::Identify { aid, thing_id } => {
                        state.emit_identify_event(aid, thing_id);
                    }
                    WriteResolution::Error(status) => {
                        item_status = status;
                    }
                    WriteResolution::TotemRequest(target) => {
                        // Never stamp arbitrary LAN controller writes as Origin::Human;
                        // Totem's bus stamps Origin from this adapter's PrincipalKind::Adapter.
                        let req_event = Event::request(
                            target.thing_id,
                            target.path,
                            target.request_schema,
                            target.payload,
                            state.config.request_deadline_ms,
                            state.ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        let corr_id = req_event.correlation_id();
                        if let Some(cid) = corr_id {
                            state.in_flight_originators.write().insert(cid, conn_id);
                        }
                        let req_res = state.ctx.request(req_event).await;
                        match req_res {
                            Ok(reply) => match reply.kind {
                                EventKind::Response { .. } => {
                                    // Update local cache immediately and notify OTHER subscribed controllers.
                                    let updates = state.mapper.write().apply_totem_event(
                                        reply.thing_id,
                                        &reply.schema,
                                        &reply.payload,
                                    );
                                    if !updates.is_empty() {
                                        state.broadcast_characteristic_updates(
                                            &updates,
                                            Some(conn_id),
                                        );
                                    }
                                    if item.r.unwrap_or(false) {
                                        any_write_response = true;
                                        response_val = state
                                            .mapper
                                            .read()
                                            .read_characteristic(item.aid, item.iid)
                                            .ok();
                                    }
                                }
                                EventKind::Rejection { reason, .. } => {
                                    item_status = map_rejection_to_hap_status(&reason);
                                }
                                _ => {
                                    item_status = HapStatus::ServiceCommunicationFailure;
                                }
                            },
                            Err(CoreError::Denied(_)) => {
                                item_status = HapStatus::InsufficientPrivileges;
                            }
                            Err(CoreError::RateLimited { .. }) => {
                                item_status = HapStatus::ResourceBusy;
                            }
                            Err(_) => {
                                item_status = HapStatus::ServiceCommunicationFailure;
                            }
                        }
                        if let Some(cid) = corr_id {
                            state.in_flight_originators.write().remove(&cid);
                        }
                    }
                }
            }
        }

        if item_status != HapStatus::Success {
            any_error = true;
        }
        let mut entry = json!({
            "aid": item.aid,
            "iid": item.iid,
            "status": item_status.as_i32(),
        });
        if let Some(rv) = response_val {
            entry["value"] = rv;
        }
        statuses.push(entry);
    }

    if any_error {
        HapHttpResponse::multi_status_json(&json!({ "characteristics": statuses }))
    } else if any_write_response {
        HapHttpResponse::ok_json(&json!({ "characteristics": statuses }))
    } else {
        HapHttpResponse::no_content()
    }
}

/// Translates a `totem-core` synthetic `RejectionReason` into the exact HAP R2 status code.
pub fn map_rejection_to_hap_status(reason: &RejectionReason) -> HapStatus {
    match reason {
        RejectionReason::Denied { .. } => HapStatus::InsufficientPrivileges,
        RejectionReason::NoRoute => HapStatus::ServiceCommunicationFailure,
        RejectionReason::Timeout => HapStatus::OperationTimedOut,
        RejectionReason::RateLimited { .. } => HapStatus::ResourceBusy,
        RejectionReason::LoopDetected { .. } => HapStatus::ServiceCommunicationFailure,
    }
}
