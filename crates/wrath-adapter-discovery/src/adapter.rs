//! `DiscoveryAdapter`: passive LAN mDNS/DNS-SD + SSDP/UPnP discovery adapter
//! emitting normalized `discovery.found@1` and `discovery.lost@1` events with
//! declarative catalog matching, bounded global/per-IP candidate caps, TTL clamping,
//! and `ExternalUntrusted` provenance.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};
use tracing::warn;
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, EgressRule, Event, Grant,
    GrantEffect, GrantTarget, Origin, Path, PrincipalId, PrincipalKind, SandboxCapability,
    SchemaName, SchemaPattern, SubscriberClass, ThingId,
};

use crate::catalog::DiscoveryCatalog;
use crate::mdns::AddressLease;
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

#[derive(Clone)]
struct ActiveEntry {
    source_key: String,
    payload: DiscoveryFoundPayload,
    // A and AAAA records have independent leases, even for the same SRV target.
    address_expiries: BTreeMap<String, DateTime<Utc>>,
}

fn apply_address_leases(
    expiries: &mut BTreeMap<String, DateTime<Utc>>,
    leases: &BTreeMap<String, AddressLease>,
    now: DateTime<Utc>,
    max_ttl: u32,
) {
    expiries.retain(|_, expiry| *expiry > now);
    for (address, lease) in leases {
        match lease {
            AddressLease::Withdraw => {
                expiries.remove(address);
            }
            AddressLease::Renew(ttl) => {
                let seconds = ttl.get().min(max_ttl.max(1));
                expiries.insert(
                    address.clone(),
                    now + ChronoDuration::seconds(seconds.into()),
                );
                if expiries.len() > MAX_ADDRESSES {
                    expiries.pop_last();
                }
            }
        }
    }
}

impl ActiveEntry {
    fn prune_addresses(&mut self, now: DateTime<Utc>) -> bool {
        let before = self.address_expiries.len();
        self.address_expiries.retain(|_, expiry| *expiry > now);
        if before == self.address_expiries.len() {
            return false;
        }
        self.payload
            .addresses
            .retain(|ip| self.address_expiries.contains_key(ip));
        true
    }
}

#[derive(Clone, Default)]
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

    fn evict_unmatched(
        &mut self,
        recognized: bool,
        only_source: Option<&str>,
    ) -> Option<DiscoveryFoundPayload> {
        if !recognized {
            return None;
        }
        let victim = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.payload.matched_adapters.is_empty())
            .filter(|(_, entry)| only_source.is_none_or(|src| entry.source_key == src))
            .min_by(|(fp_a, a), (fp_b, b)| {
                (a.payload.last_seen, a.payload.first_seen, *fp_a).cmp(&(
                    b.payload.last_seen,
                    b.payload.first_seen,
                    *fp_b,
                ))
            })
            .map(|(fp, _)| fp.clone())?;
        self.remove_entry(&victim)
    }
}

/// Clean-room Passive LAN Auto-Discovery Adapter.
pub struct DiscoveryAdapter {
    config: DiscoveryAdapterConfig,
    manifest: AdapterManifest,
    listeners: Vec<Arc<dyn DiscoveryListener>>,
    active: watch::Sender<Arc<ActiveState>>,
}

impl DiscoveryAdapter {
    pub fn new(config: DiscoveryAdapterConfig, listeners: Vec<Arc<dyn DiscoveryListener>>) -> Self {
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
            active: watch::Sender::new(Arc::default()),
        }
    }

    /// Returns a snapshot of all currently active (non-expired) discovered LAN candidates.
    pub fn active_candidates(&self) -> Vec<DiscoveryFoundPayload> {
        let snapshot = self.active.borrow().clone();
        snapshot
            .entries
            .values()
            .map(|e| e.payload.clone())
            .collect()
    }
}

#[derive(Debug)]
enum Capacity {
    Source(String),
    Global,
}

impl ActiveState {
    fn announce(
        &mut self,
        config: &DiscoveryAdapterConfig,
        mut cand: RawCandidate,
        now: DateTime<Utc>,
        lost_on_cap: &mut Vec<(DiscoveryFoundPayload, LostReason)>,
    ) -> Result<Option<DiscoveryFoundPayload>, Capacity> {
        let fp = compute_fingerprint(
            cand.transport,
            &cand.scope,
            &cand.service_type,
            &cand.instance_name,
        );
        let matched_adapters = config.catalog.match_service(
            cand.transport,
            &cand.service_type,
            &cand.instance_name,
            &cand.properties,
        );
        let max_ttl = config.max_ttl_secs.max(1);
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

        let mut entry = self.entries.get_mut(&fp);
        let mut address_expiries = BTreeMap::new();
        if cand.transport == DiscoveryTransport::Mdns {
            // Only renew addresses in this packet. A change of host drops the old set.
            if let Some(previous) = entry.as_deref_mut().filter(|e| e.payload.host == cand.host) {
                address_expiries = std::mem::take(&mut previous.address_expiries);
            }
            apply_address_leases(&mut address_expiries, &cand.address_leases, now, max_ttl);
            // Prefer live DNS answers to the packet source, even across packets.
            if !address_expiries.is_empty() || !cand.address_leases.is_empty() {
                cand.addresses = address_expiries.keys().cloned().collect();
            }
        }
        if let Some(entry) = entry {
            entry.address_expiries = address_expiries;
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
            existing.expires_at = existing.expires_at.max(expires_at);
            existing.matched_adapters = matched_adapters;

            return Ok(material_change.then(|| existing.clone()));
        }

        self.remove_expired(now, lost_on_cap);
        // A recognized service can displace unmatched noise at either cap.
        let recognized = !matched_adapters.is_empty();
        if self
            .per_source_counts
            .get(&source_key)
            .copied()
            .unwrap_or(0)
            >= config.max_candidates_per_source_ip
        {
            let Some(prev) = self.evict_unmatched(recognized, Some(&source_key)) else {
                return Err(Capacity::Source(source_key));
            };
            lost_on_cap.push((prev, LostReason::Evicted));
        }
        if self.entries.len() >= config.max_active_candidates {
            let Some(prev) = self.evict_unmatched(recognized, None) else {
                return Err(Capacity::Global);
            };
            lost_on_cap.push((prev, LostReason::Evicted));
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
        *self
            .per_source_counts
            .entry(source_key.clone())
            .or_insert(0) += 1;
        self.entries.insert(
            fp,
            ActiveEntry {
                source_key,
                address_expiries,
                payload: payload.clone(),
            },
        );
        Ok(Some(payload))
    }

    fn remove_expired(
        &mut self,
        now: DateTime<Utc>,
        lost: &mut Vec<(DiscoveryFoundPayload, LostReason)>,
    ) {
        let expired: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, entry)| now >= entry.payload.expires_at)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            if let Some(prev) = self.remove_entry(&key) {
                lost.push((prev, LostReason::TtlExpired));
            }
        }
    }
}

impl DiscoveryAdapter {
    fn emit_found(
        &self,
        ctx: &AdapterContext,
        observer_thing_id: ThingId,
        payload: DiscoveryFoundPayload,
    ) {
        let event = Event::fact(
            observer_thing_id,
            self.config.owned_prefix.clone(),
            schemas::discovery_found(),
            serde_json::to_value(payload).unwrap_or_default(),
            ctx.principal().clone(),
            Origin::ExternalUntrusted,
        );
        if let Err(err) = ctx.emit(event) {
            warn!(error = %err, "Could not announce a device that was found");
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

        let obs_open = !self.listeners.is_empty();
        let mut found = Vec::new();
        let mut lost = Vec::new();
        loop {
            let observation = tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                _ = ticker.tick() => None,
                maybe_obs = obs_rx.recv(), if obs_open => {
                    let Some(obs) = maybe_obs else {
                        break;
                    };
                    Some(obs)
                }
            };

            let now = Utc::now();
            let mut dropped = None;
            self.active.send_modify(|snapshot| {
                let active = Arc::make_mut(snapshot);
                match observation {
                    Some(DiscoveryObservation::Announce(cand)) => {
                        match active.announce(&self.config, cand, now, &mut lost) {
                            Ok(Some(payload)) => found.push(payload),
                            Ok(None) => {}
                            Err(cap) => dropped = Some(cap),
                        }
                    }
                    Some(DiscoveryObservation::MdnsAddresses {
                        scope,
                        host,
                        leases,
                    }) => {
                        for entry in active.entries.values_mut() {
                            let payload = &mut entry.payload;
                            if payload.transport != DiscoveryTransport::Mdns
                                || payload.scope != scope
                                || !payload
                                    .host
                                    .as_deref()
                                    .is_some_and(|h| h.eq_ignore_ascii_case(&host))
                                || payload.expires_at <= now
                            {
                                continue;
                            }
                            apply_address_leases(
                                &mut entry.address_expiries,
                                &leases,
                                now,
                                self.config.max_ttl_secs,
                            );
                            if !payload.addresses.iter().eq(entry.address_expiries.keys()) {
                                payload.addresses =
                                    entry.address_expiries.keys().cloned().collect();
                                found.push(payload.clone());
                            }
                        }
                    }
                    Some(DiscoveryObservation::Withdraw {
                        transport,
                        scope,
                        service_type,
                        instance_name,
                        reason,
                    }) => {
                        let fp =
                            compute_fingerprint(transport, &scope, &service_type, &instance_name);
                        if let Some(prev) = active.remove_entry(&fp) {
                            lost.push((prev, reason));
                        }
                    }
                    None => {
                        active.remove_expired(now, &mut lost);
                        for entry in active.entries.values_mut() {
                            if entry.prune_addresses(now) {
                                found.push(entry.payload.clone());
                            }
                        }
                    }
                }
            });
            match dropped {
                Some(Capacity::Source(source)) => warn!(
                    %source,
                    limit = self.config.max_candidates_per_source_ip,
                    "dropping discovery candidate: per-source-IP cap reached"
                ),
                Some(Capacity::Global) => warn!(
                    limit = self.config.max_active_candidates,
                    "dropping discovery candidate: global active cap reached"
                ),
                None => {}
            }
            for (prev, reason) in lost.drain(..) {
                self.emit_lost(&ctx, observer_thing_id, prev, reason);
            }
            for payload in found.drain(..) {
                self.emit_found(&ctx, observer_thing_id, payload);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_address_leases_expire_independently_of_the_service_and_each_other() {
        let start = Utc::now();
        let mut state = ActiveState::default();
        let candidate = RawCandidate {
            transport: DiscoveryTransport::Mdns,
            scope: "lan".into(),
            source_ip: None,
            service_type: "_test._tcp.local".into(),
            instance_name: "device".into(),
            host: Some("device.local".into()),
            addresses: vec!["192.0.2.1".into(), "::1".into()],
            address_leases: BTreeMap::from([
                ("192.0.2.1".into(), 2.into()),
                ("::1".into(), 7.into()),
            ]),
            port: Some(80),
            location: None,
            properties: BTreeMap::new(),
            ttl_secs: 4500,
        };
        state
            .announce(
                &DiscoveryAdapterConfig::default(),
                candidate,
                start,
                &mut Vec::new(),
            )
            .unwrap();
        let entry = state.entries.values_mut().next().unwrap();
        assert!(entry.prune_addresses(start + ChronoDuration::seconds(2)));
        assert_eq!(entry.payload.addresses, ["::1"]);
        assert!(entry.prune_addresses(start + ChronoDuration::seconds(7)));
        assert!(entry.payload.addresses.is_empty());
        assert_eq!(
            entry.payload.expires_at,
            start + ChronoDuration::seconds(3600)
        );
    }

    #[test]
    fn mdns_renews_only_addresses_in_the_packet() {
        let config = DiscoveryAdapterConfig::default();
        let mut state = ActiveState::default();
        let start = Utc::now();
        let mut announce = |seconds, address: &str| {
            let candidate = RawCandidate {
                transport: DiscoveryTransport::Mdns,
                scope: "lan".into(),
                source_ip: None,
                service_type: "_hap._tcp.local".into(),
                instance_name: "light".into(),
                host: Some("light.local".into()),
                addresses: vec![address.into(), address.into()],
                address_leases: BTreeMap::from([(address.into(), 10.into())]),
                port: Some(80),
                location: None,
                properties: Default::default(),
                ttl_secs: 10,
            };
            let now = start + ChronoDuration::seconds(seconds);
            state
                .announce(&config, candidate, now, &mut Vec::new())
                .unwrap()
                .map(|p| p.addresses)
        };
        let old = "192.0.2.1";
        let new = "192.0.2.2";
        assert_eq!(announce(0, old).unwrap(), [old]);
        assert_eq!(announce(3, new).unwrap(), [old, new]);
        assert!(announce(9, new).is_none());
        assert_eq!(announce(10, new).unwrap(), [new]);
        assert!(announce(11, new).is_none());
    }
}
