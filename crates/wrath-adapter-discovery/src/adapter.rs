//! `DiscoveryAdapter`: passive LAN mDNS/DNS-SD + SSDP/UPnP discovery adapter
//! emitting normalized `discovery.found@1` and `discovery.lost@1` events with
//! declarative catalog matching, bounded global/per-IP candidate caps, TTL clamping,
//! and `ExternalUntrusted` provenance.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, EgressRule, Event, Grant,
    GrantEffect, GrantTarget, Origin, Path, PrincipalId, PrincipalKind, SandboxCapability,
    SchemaName, SchemaPattern, SubscriberClass, ThingId,
};
use tracing::warn;

use crate::catalog::DiscoveryCatalog;
use crate::listener::{DiscoveryListener, DiscoveryObservation, RawCandidate};
use crate::schemas::{
    self, DiscoveryFoundPayload, DiscoveryLostPayload, DiscoveryTransport, LostReason,
};

/// Default global cap on concurrently tracked active discovery candidates.
pub const DEFAULT_MAX_ACTIVE_CANDIDATES: usize = 2048;

/// Default per-source-IP cap on concurrently tracked active discovery candidates.
pub const DEFAULT_MAX_CANDIDATES_PER_SOURCE_IP: usize = 64;

/// Default maximum clamped TTL for any LAN discovery candidate (1 hour).
pub const DEFAULT_MAX_TTL_SECS: u32 = 3600;

// Some SSDP devices renew just after their advertised lease runs out.
const MIN_SSDP_TTL_SECS: u32 = 300;
const MAX_ADDRESSES: usize = 16;

/// Configuration for [`DiscoveryAdapter`].
#[derive(Debug, Clone)]
pub struct DiscoveryAdapterConfig {
    pub name: String,
    pub principal: PrincipalId,
    pub owned_prefix: Path,
    pub catalog: DiscoveryCatalog,
    /// Interval for checking candidate TTL expiration.
    pub expiry_sweep_interval: Duration,
    /// Global maximum number of active discovered candidates held in memory.
    pub max_active_candidates: usize,
    /// Maximum number of active discovered candidates allowed from a single source IP.
    pub max_candidates_per_source_ip: usize,
    /// Maximum allowed candidate TTL in seconds (values above this are clamped).
    pub max_ttl_secs: u32,
}

impl Default for DiscoveryAdapterConfig {
    fn default() -> Self {
        Self {
            name: "wrath-adapter-discovery".to_string(),
            principal: PrincipalId::new("/adapters/discovery").expect("static principal valid"),
            owned_prefix: Path::new("/adapters/discovery").expect("static prefix valid"),
            catalog: DiscoveryCatalog::default_builtin(),
            expiry_sweep_interval: Duration::from_secs(1),
            max_active_candidates: DEFAULT_MAX_ACTIVE_CANDIDATES,
            max_candidates_per_source_ip: DEFAULT_MAX_CANDIDATES_PER_SOURCE_IP,
            max_ttl_secs: DEFAULT_MAX_TTL_SECS,
        }
    }
}

struct ActiveEntry {
    source_key: String,
    payload: DiscoveryFoundPayload,
}

#[derive(Default)]
struct ActiveState {
    entries: HashMap<String, ActiveEntry>,
    per_source_counts: HashMap<String, usize>,
}

impl ActiveState {
    fn remove_entry(&mut self, fingerprint: &str) -> Option<DiscoveryFoundPayload> {
        let removed = self.entries.remove(fingerprint)?;
        if let Some(count) = self.per_source_counts.get_mut(&removed.source_key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_source_counts.remove(&removed.source_key);
            }
        }
        Some(removed.payload)
    }

    fn oldest_unmatched(&self, only_source: Option<&str>) -> Option<String> {
        self.entries
            .iter()
            .filter(|(_, entry)| entry.payload.matched_adapters.is_empty())
            .filter(|(_, entry)| only_source.is_none_or(|src| entry.source_key == src))
            .min_by(|(fp_a, a), (fp_b, b)| {
                (a.payload.last_seen, a.payload.first_seen, *fp_a)
                    .cmp(&(b.payload.last_seen, b.payload.first_seen, *fp_b))
            })
            .map(|(fp, _)| fp.clone())
    }
}

/// Clean-room Passive LAN Auto-Discovery Adapter.
pub struct DiscoveryAdapter {
    config: DiscoveryAdapterConfig,
    manifest: AdapterManifest,
    listeners: Vec<Arc<dyn DiscoveryListener>>,
    active: Arc<RwLock<ActiveState>>,
}

impl DiscoveryAdapter {
    pub fn new(
        config: DiscoveryAdapterConfig,
        listeners: Vec<Arc<dyn DiscoveryListener>>,
    ) -> Self {
        let mut schemas_emitted: Vec<SchemaName> = schemas::all_discovery_schemas()
            .into_iter()
            .map(|s| s.name)
            .collect();
        schemas_emitted.push(SchemaName::adapter_health());

        let bus_grants = vec![
            Grant::new(
                config.principal.clone(),
                BusAction::Emit,
                GrantTarget::ExactPath(config.owned_prefix.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
            Grant::new(
                config.principal.clone(),
                BusAction::RegisterSchema,
                GrantTarget::ExactPath(Path::new("/system/bus").expect("static bus path valid")),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
        ];

        let manifest = AdapterManifest {
            name: config.name.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: config.principal.clone(),
            principal_kind: PrincipalKind::ExternalUntrusted,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: config.owned_prefix.clone(),
            is_policy_adapter: false,
            schemas_emitted,
            schemas_accepted: Vec::new(),
            bus_grants,
            sandbox: vec![
                // Strictly local CIDRs (M6); multicast listeners are governed by Hardware("mdns"/"ssdp").
                SandboxCapability::Egress(EgressRule::LocalOnly {
                    cidrs: vec![
                        "127.0.0.1/32".to_string(),
                        "10.0.0.0/8".to_string(),
                        "172.16.0.0/12".to_string(),
                        "192.168.0.0/16".to_string(),
                    ],
                }),
                SandboxCapability::Hardware("mdns".to_string()),
                SandboxCapability::Hardware("ssdp".to_string()),
            ],
        };

        Self {
            config,
            manifest,
            listeners,
            active: Arc::new(RwLock::new(ActiveState::default())),
        }
    }

    /// Returns a snapshot of all currently active (non-expired) discovered LAN candidates.
    pub fn active_candidates(&self) -> Vec<DiscoveryFoundPayload> {
        self.active
            .read()
            .entries
            .values()
            .map(|e| e.payload.clone())
            .collect()
    }

    fn handle_observation(
        &self,
        ctx: &AdapterContext,
        observer_thing_id: ThingId,
        obs: DiscoveryObservation,
    ) {
        match obs {
            DiscoveryObservation::Announce(cand) => {
                self.handle_announce(ctx, observer_thing_id, cand);
            }
            DiscoveryObservation::Withdraw {
                transport,
                scope,
                service_type,
                instance_name,
                reason,
            } => {
                self.handle_withdraw(
                    ctx,
                    observer_thing_id,
                    transport,
                    &scope,
                    &service_type,
                    &instance_name,
                    reason,
                );
            }
        }
    }

    fn handle_announce(
        &self,
        ctx: &AdapterContext,
        observer_thing_id: ThingId,
        mut cand: RawCandidate,
    ) {
        let now = Utc::now();
        let fp = compute_fingerprint(
            cand.transport,
            &cand.scope,
            &cand.service_type,
            &cand.instance_name,
        );
        let matched_adapters = self.config.catalog.match_service(
            cand.transport,
            &cand.service_type,
            &cand.instance_name,
            &cand.properties,
        );
        let max_ttl = self.config.max_ttl_secs.max(1);
        let floor = match cand.transport {
            DiscoveryTransport::Ssdp => MIN_SSDP_TTL_SECS,
            DiscoveryTransport::Mdns => 1,
        };
        let ttl = cand.ttl_secs.max(floor).min(max_ttl);
        let expires_at = now + ChronoDuration::seconds(ttl as i64);
        let source_key = cand
            .source_ip
            .clone()
            .or_else(|| cand.addresses.first().cloned())
            .unwrap_or_else(|| "unknown".to_string());

        let mut lost_on_cap: Vec<(DiscoveryFoundPayload, LostReason)> = Vec::new();
        let should_emit = {
            let mut active = self.active.write();
            // A and AAAA answers can arrive separately. Keep the union for this host
            // until withdrawal or expiry, with a stable order even at the cap.
            if cand.transport == DiscoveryTransport::Mdns {
                if let Some(entry) = active.entries.get(&fp) {
                    let previous = &entry.payload;
                    if previous.host == cand.host && previous.expires_at > now {
                        cand.addresses.extend(previous.addresses.iter().cloned());
                    }
                }
                cand.addresses.sort_unstable();
                cand.addresses.dedup();
                cand.addresses.truncate(MAX_ADDRESSES);
            }
            if let Some(entry) = active.entries.get_mut(&fp) {
                let existing = &mut entry.payload;
                let material_change = existing.host != cand.host
                    || existing.addresses != cand.addresses
                    || existing.port != cand.port
                    || existing.location != cand.location
                    || existing.properties != cand.properties
                    || existing.matched_adapters != matched_adapters;

                existing.host = cand.host;
                existing.addresses = cand.addresses;
                existing.port = cand.port;
                existing.location = cand.location;
                existing.properties = cand.properties;
                existing.ttl_secs = ttl;
                existing.last_seen = now;
                // Do not let a short-TTL refresh (for example a 120s SRV packet) shorten an
                // active candidate's longer deadline from an earlier PTR announcement.
                existing.expires_at = existing.expires_at.max(expires_at);
                existing.matched_adapters = matched_adapters;

                if material_change {
                    Some(existing.clone())
                } else {
                    None
                }
            } else {
                // Reclaim already-expired entries before checking caps.
                let expired_keys: Vec<String> = active
                    .entries
                    .iter()
                    .filter(|(_, entry)| now >= entry.payload.expires_at)
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in expired_keys {
                    if let Some(prev) = active.remove_entry(&k) {
                        lost_on_cap.push((prev, LostReason::TtlExpired));
                    }
                }

                let is_recognized = !matched_adapters.is_empty();

                // Enforce per-source-IP cap, preferring recognized candidates over unmatched noise.
                let per_src = active
                    .per_source_counts
                    .get(&source_key)
                    .copied()
                    .unwrap_or(0);
                if per_src >= self.config.max_candidates_per_source_ip {
                    let evicted = is_recognized
                        .then(|| active.oldest_unmatched(Some(&source_key)))
                        .flatten()
                        .and_then(|victim| active.remove_entry(&victim));
                    if let Some(prev) = evicted {
                        lost_on_cap.push((prev, LostReason::Evicted));
                        Some(())
                    } else {
                        warn!(
                            source = %source_key,
                            limit = self.config.max_candidates_per_source_ip,
                            "dropping discovery candidate: per-source-IP cap reached"
                        );
                        None
                    }
                } else {
                    Some(())
                }
                .and_then(|()| {
                    // Enforce global cap, evicting the oldest unmatched chatter when a recognized
                    // newcomer arrives so unknown devices cannot starve known integrations.
                    if active.entries.len() >= self.config.max_active_candidates {
                        let evicted = is_recognized
                            .then(|| active.oldest_unmatched(None))
                            .flatten()
                            .and_then(|victim| active.remove_entry(&victim));
                        if let Some(prev) = evicted {
                            lost_on_cap.push((prev, LostReason::Evicted));
                        } else {
                            warn!(
                                limit = self.config.max_active_candidates,
                                "dropping discovery candidate: global active cap reached"
                            );
                            return None;
                        }
                    }

                    let payload = DiscoveryFoundPayload {
                        fingerprint: fp.clone(),
                        transport: cand.transport,
                        scope: cand.scope,
                        service_type: cand.service_type,
                        instance_name: cand.instance_name,
                        host: cand.host,
                        addresses: cand.addresses,
                        port: cand.port,
                        location: cand.location,
                        properties: cand.properties,
                        ttl_secs: ttl,
                        first_seen: now,
                        last_seen: now,
                        expires_at,
                        matched_adapters,
                    };
                    *active
                        .per_source_counts
                        .entry(source_key.clone())
                        .or_insert(0) += 1;
                    active.entries.insert(
                        fp,
                        ActiveEntry {
                            source_key,
                            payload: payload.clone(),
                        },
                    );
                    Some(payload)
                })
            }
        };

        for (prev, reason) in lost_on_cap {
            self.emit_lost(ctx, observer_thing_id, prev, reason);
        }

        if let Some(payload) = should_emit {
            let json_payload = serde_json::to_value(&payload).unwrap_or_default();
            // Always mark passive LAN discovery events as ExternalUntrusted (Invariant 9).
            let event = Event::fact(
                observer_thing_id,
                self.config.owned_prefix.clone(),
                schemas::discovery_found(),
                json_payload,
                ctx.principal().clone(),
                Origin::ExternalUntrusted,
            );
            if let Err(err) = ctx.emit(event) {
                warn!(error = %err, "Could not announce a device that was found");
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_withdraw(
        &self,
        ctx: &AdapterContext,
        observer_thing_id: ThingId,
        transport: DiscoveryTransport,
        scope: &str,
        service_type: &str,
        instance_name: &str,
        reason: LostReason,
    ) {
        let fp = compute_fingerprint(transport, scope, service_type, instance_name);
        let removed = self.active.write().remove_entry(&fp);
        let Some(prev) = removed else {
            return;
        };

        self.emit_lost(ctx, observer_thing_id, prev, reason);
    }

    fn sweep_expired(&self, ctx: &AdapterContext, observer_thing_id: ThingId) {
        let now = Utc::now();
        let expired: Vec<DiscoveryFoundPayload> = {
            let mut active = self.active.write();
            let expired_keys: Vec<String> = active
                .entries
                .iter()
                .filter(|(_, entry)| now >= entry.payload.expires_at)
                .map(|(k, _)| k.clone())
                .collect();
            expired_keys
                .into_iter()
                .filter_map(|k| active.remove_entry(&k))
                .collect()
        };

        for prev in expired {
            self.emit_lost(ctx, observer_thing_id, prev, LostReason::TtlExpired);
        }
    }

    fn emit_lost(
        &self,
        ctx: &AdapterContext,
        observer_thing_id: ThingId,
        prev: DiscoveryFoundPayload,
        reason: LostReason,
    ) {
        let lost = DiscoveryLostPayload {
            fingerprint: prev.fingerprint,
            transport: prev.transport,
            scope: prev.scope,
            service_type: prev.service_type,
            instance_name: prev.instance_name,
            reason,
            matched_adapters: prev.matched_adapters,
            lost_at: Utc::now(),
        };
        let event = Event::fact(
            observer_thing_id,
            self.config.owned_prefix.clone(),
            schemas::discovery_lost(),
            serde_json::to_value(&lost).unwrap_or_default(),
            ctx.principal().clone(),
            Origin::ExternalUntrusted,
        );
        if let Err(err) = ctx.emit(event) {
            warn!(error = %err, "Could not announce a device that went away");
        }
    }
}

#[async_trait]
impl Adapter for DiscoveryAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        for schema in schemas::all_discovery_schemas() {
            ctx.register_schema(schema)?;
        }

        let observer_thing_id = ctx.register_thing(
            self.config.owned_prefix.clone(),
            vec![schemas::discovery_found(), schemas::discovery_lost()],
            Vec::new(),
        )?;

        let (obs_tx, mut obs_rx) = mpsc::channel::<DiscoveryObservation>(256);
        let mut forwarders = Vec::with_capacity(self.listeners.len());

        for listener in &self.listeners {
            let l = Arc::clone(listener);
            let tx = obs_tx.clone();
            let mut shut = shutdown.clone();
            forwarders.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() {
                                break;
                            }
                        }
                        maybe_obs = l.next_observation() => {
                            let Some(obs) = maybe_obs else {
                                break;
                            };
                            if tx.send(obs).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }));
        }
        drop(obs_tx);

        let sweep_interval = self
            .config
            .expiry_sweep_interval
            .max(Duration::from_millis(25));
        let mut ticker = tokio::time::interval(sweep_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    self.sweep_expired(&ctx, observer_thing_id);
                }
                maybe_obs = obs_rx.recv() => {
                    let Some(obs) = maybe_obs else {
                        break;
                    };
                    self.handle_observation(&ctx, observer_thing_id, obs);
                }
            }
        }

        for handle in forwarders {
            handle.abort();
        }
        Ok(())
    }
}

/// Computes a stable SHA-256 fingerprint for candidate deduplication and loss correlation.
///
/// Fingerprints are disposable correlation keys, never immutable `ThingId`s.
pub fn compute_fingerprint(
    transport: DiscoveryTransport,
    scope: &str,
    service_type: &str,
    instance_name: &str,
) -> String {
    let mut hasher = Sha256::new();
    let t = match transport {
        DiscoveryTransport::Mdns => "mdns",
        DiscoveryTransport::Ssdp => "ssdp",
    };
    hasher.update(t.as_bytes());
    hasher.update(b"|");
    hasher.update(scope.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(
        service_type
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .as_bytes(),
    );
    hasher.update(b"|");
    hasher.update(
        instance_name
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .as_bytes(),
    );
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}
