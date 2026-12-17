//! Startup restore of persisted state into a live [`EventBus`].
//!
//! Restore identities before mounts and grants. A pinned grant always names its original
//! Thing, even if a different device has since taken over the path.

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use uuid::Uuid;
use wrath_adapter_flow::{FlowSpec, SceneSpec};
use wrath_adapter_sdk::wrath_core::{
    CoreError, EventBus, GrantTarget, KnownThing, PrincipalId, ThingId,
};

use crate::store::{is_device_path, StateStore};

/// Summary of a successful startup restore.
#[derive(Debug, Clone, Default)]
pub struct StartupRestoreReport {
    /// Number of persisted mounts restored into the bus path tree.
    pub things_restored: usize,
    /// Number of kept device identities handed back to the path tree.
    pub identities_restored: usize,
    /// Persisted `ThingId` -> runtime `ThingId` mapping for this boot.
    pub thing_id_map: HashMap<ThingId, ThingId>,
    /// Number of non-revoked principals restored into the grant table.
    pub principals_restored: usize,
    /// Number of non-expired Grants restored into the grant table.
    pub grants_restored: usize,
    /// Persisted declarative Flows ready to be re-installed by the Flow Adapter.
    pub flows: Vec<FlowSpec>,
    /// Persisted Scenes, in the order they were first stored, for the Flow Adapter to load.
    pub scenes: Vec<SceneSpec>,
}

/// Restores persisted mounts, principals, Grants and Flows into `bus`.
pub fn restore_state_into_bus(
    store: &StateStore,
    bus: &EventBus,
) -> Result<StartupRestoreReport, CoreError> {
    crate::policy::install(bus);
    for id in store.protected_loads()? {
        bus.protect_load(id, true)?;
    }
    let mut report = StartupRestoreReport::default();

    // Every device takes back the id it had when its owner mounts it again, so ids saved by
    // a client, routines and grants pinned to a device keep matching after a restart.
    let mut known_ids: HashSet<ThingId> = HashSet::new();
    for (path, known) in store.list_identities()? {
        known_ids.insert(known.thing_id);
        bus.paths().remember(path, known);
        report.identities_restored += 1;
    }

    for mount in store.list_thing_mounts()? {
        let Some(owner) = mount.owner else { continue };
        let path = mount.primary_path;
        if !is_device_path(&path) {
            continue;
        }
        // A mount can predate the identity journal. Never rebind a stale row or its
        // pinned grants to another owner or a replacement at the same path.
        match bus.paths().known(&path) {
            Some(known) if known.thing_id != mount.thing_id || known.owner.as_ref() != Some(&owner) => {
                tracing::warn!(%path, "skipping a saved device whose identity changed");
                continue;
            }
            None => bus.paths().remember(
                path.clone(),
                KnownThing {
                    thing_id: mount.thing_id,
                    owner: Some(owner.clone()),
                    since: mount.created_at,
                },
            ),
            Some(_) => {}
        }
        if bus.paths().resolve(&path) != Some(mount.thing_id) {
            if let Err(error) = bus.paths().restore_owned_unclaimed(
                path.clone(),
                mount.schemas_emitted,
                mount.schemas_accepted,
                owner,
                mount.aliases.into_iter().filter(is_device_path).collect(),
            ) {
                tracing::warn!(%path, %error, "could not restore the saved device");
                continue;
            }
        }
        known_ids.insert(mount.thing_id);
        report.thing_id_map.insert(mount.thing_id, mount.thing_id);
        report.things_restored += 1;
    }

    let principals = store.list_principals()?;
    let mut active: HashSet<PrincipalId> = HashSet::new();
    active.insert(PrincipalId::root());
    for principal in &principals {
        if principal.revoked {
            continue;
        }
        active.insert(principal.principal.clone());
        if principal.kind != principal.role.principal_kind()
            || principal.subscriber_class != principal.role.subscriber_class()
        {
            return Err(CoreError::Denied("inconsistent household role".into()));
        }
        bus.grants()
            .register_household(principal.principal.clone(), principal.role);
        report.principals_restored += 1;
    }

    // Collect grant ids already present so a repeated restore is idempotent.
    let mut present: HashSet<Uuid> = HashSet::new();
    for principal in &active {
        for grant in bus.grants().list_for_principal(principal) {
            present.insert(grant.id);
        }
    }

    let now = Utc::now();
    for grant in store.list_grants()? {
        if grant.is_expired(now) || !active.contains(&grant.principal) {
            continue;
        }
        if !present.insert(grant.id) {
            continue;
        }
        if let GrantTarget::Thing(id) = &grant.target {
            if !known_ids.contains(id) {
                tracing::warn!(grant_id = %grant.id, persisted_thing_id = %id,
                    "a saved permission names a device the hub no longer knows");
            }
        }

        match bus.grants().add_grant(grant) {
            Ok(_) => report.grants_restored += 1,
            Err(err) => {
                tracing::warn!(error = %err, "skipped Grant that the bus refused on restore")
            }
        }
    }

    report.flows = store.list_flows()?;
    report.scenes = store.list_scenes()?;
    Ok(report)
}
