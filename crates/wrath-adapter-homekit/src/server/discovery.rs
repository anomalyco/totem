//! Discovery is serialized by the bridge owner. GETs can use a clean snapshot
//! directly, including when no accessory facts have arrived since boot.

use super::*;
use crate::mapper::PendingAidWrite;
use crate::store::{PairingStoreError, PersistedAidEntry};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

#[derive(Clone)]
pub(super) enum Discovery {
    Initial,
    Clean(Arc<[ThingRecord]>),
    Dirty { deadline: Instant, cap: Instant },
}

impl Discovery {
    pub(super) fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Dirty { deadline, .. } => Some(*deadline),
            _ => None,
        }
    }
}

impl BridgeOwner {
    pub(super) fn mark_dirty(&mut self, unmapped: bool) {
        let now = Instant::now();
        let config = &self.state.config;
        let first = self.current.discovery.deadline().is_none();
        let cap = match self.current.discovery {
            Discovery::Dirty { cap, .. } => cap,
            _ => now + config.discovery_max_wait,
        };
        let mut deadline = now + config.discovery_quiet_window;
        if unmapped {
            if let Some(last) = self.last_unmapped_refresh {
                deadline = deadline.max(last + DEFAULT_UNMAPPED_REFRESH_COOLDOWN);
            }
        }
        Arc::make_mut(&mut self.current).discovery = Discovery::Dirty {
            deadline: deadline.min(cap),
            cap,
        };
        if first {
            self.snapshots.send_replace(self.current.clone());
        }
    }

    /// Discover accessories and return whether a new configuration number was committed.
    pub(crate) async fn refresh_accessories(&mut self) -> bool {
        let visible = self.state.list_visible_things();
        if matches!(&self.current.discovery, Discovery::Clean(previous) if previous.as_ref() == visible.as_slice())
        {
            return false;
        }
        if !self.unmapped_facts.is_empty() {
            self.last_unmapped_refresh = Some(Instant::now());
        }
        let current = Arc::make_mut(&mut self.current);
        let mapper = &mut current.mapper;
        let mapped = mapper.sync_things(&visible);
        self.unmapped_order.retain(|key| {
            let (thing, schema) = key;
            if !mapper.is_live(*thing) {
                return true;
            }
            if let Some(payload) = self.unmapped_facts.remove(key) {
                mapper.apply_wrath_event(*thing, schema, &payload);
            }
            false
        });
        let topology = structural_fingerprint(mapper.accessories_json());
        let hash = Sha256::digest(topology.to_string()).into();
        let ledger = mapper.ledger();
        let prev_c = self.state.store.bridge_identity().config_number;
        match self.state.flush_store_writes(ledger, hash, mapped).await {
            Ok(changed) => {
                let pending = mapper.take_pending_aid_writes();
                current.discovery = Discovery::Clean(visible.into());
                if changed {
                    let added = pending
                        .iter()
                        .filter(|p| matches!(p, PendingAidWrite::Assign { .. }))
                        .count();
                    let removed = pending.len() - added;
                    let next_c = self.state.store.bridge_identity().config_number;
                    let accessories = topology["accessories"].as_array().map_or(0, Vec::len);
                    tracing::info!(
                        added,
                        removed,
                        prev_c,
                        next_c,
                        accessories,
                        "Apple Home accessory db +{added} -{removed}, c# {prev_c}->{next_c}"
                    );
                }
                changed
            }
            Err(err) => {
                // The next attempt replaces the whole ledger, including failed writes.
                warn!(error = %err, "failed to persist HAP topology and configuration number");
                current.discovery = Discovery::Initial;
                false
            }
        }
    }

    pub(super) async fn refresh_and_advertise(&mut self) {
        let changed = self.refresh_accessories().await;
        self.snapshots.send_replace(self.current.clone());
        if changed {
            self.publish_advertisement().await;
        }
    }
}

impl BridgeState {
    pub(super) async fn accessories_snapshot(&self) -> Result<Arc<Snapshot>, HapStatus> {
        let snapshot = self.snapshot.borrow().clone();
        // Mounts can change without a fact. The scoped path list has no revision
        // counter, so compare it before taking the fast path.
        if let Discovery::Clean(previous) = &snapshot.discovery {
            if previous.as_ref() == self.list_visible_things().as_slice() {
                return Ok(snapshot);
            }
        }
        self.submit(Command::Refresh).await?;
        Ok(self.snapshot.borrow().clone())
    }

    pub(super) async fn flush_store_writes(
        &self,
        ledger: Vec<PersistedAidEntry>,
        topology_hash: [u8; 32],
        mapped: bool,
    ) -> Result<bool, PairingStoreError> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.commit_topology(&ledger, topology_hash, mapped))
            .await
            .map_err(std::io::Error::other)?
    }
}
