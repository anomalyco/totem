//! Startup restore of persisted state into a live [`EventBus`].
//!
//! Kept identities go back first: each Thing takes back its persisted `ThingId` when it is
//! mounted again, so a Grant pinned to it matches with no rebinding. Restoring mounts before
//! Grants still matters for the map below, which stays the identity map in practice.

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use totem_adapter_flow::{FlowSpec, SceneSpec};
use totem_adapter_sdk::totem_core::{CoreError, EventBus, Grant, GrantEffect, GrantTarget, PrincipalId, ThingId};
use uuid::Uuid;

use crate::store::{PersistedThingMount, StateStore};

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
    let mut restored_mounts: Vec<(PersistedThingMount, ThingId)> = Vec::new();

    // Every device takes back the id it had when its owner mounts it again, so ids saved by
    // a client, routines and grants pinned to a device keep matching after a restart.
    let mut known_ids: HashSet<ThingId> = HashSet::new();
    for (path, known) in store.list_identities()? {
        known_ids.insert(known.thing_id);
        bus.paths().remember(path, known);
        report.identities_restored += 1;
    }

    for persisted in store.list_thing_mounts()? {
        let raw_path = persisted.primary_path.as_str();
        // Never pre-mount synthetic bus or built-in Adapter control paths before
        // their owning Adapters start and call `register_thing`.
        if raw_path == "/system/bus"
            || raw_path.starts_with("/system/")
            || raw_path == "/adapters"
            || raw_path.starts_with("/adapters/")
        {
            continue;
        }

        let runtime_id = match bus.paths().resolve(&persisted.primary_path) {
            Some(existing) => existing,
            None => match &persisted.owner {
                Some(owner) => match bus.paths().register_owned(
                    persisted.primary_path.clone(),
                    persisted.schemas_emitted.clone(),
                    persisted.schemas_accepted.clone(),
                    owner.clone(),
                ) {
                    Ok(id) => id,
                    Err(err) => {
                        tracing::warn!(
                            path = %persisted.primary_path,
                            error = %err,
                            "failed to restore owned Thing mount; continuing"
                        );
                        continue;
                    }
                },
                None => match bus.paths().register(
                    persisted.primary_path.clone(),
                    persisted.schemas_emitted.clone(),
                    persisted.schemas_accepted.clone(),
                ) {
                    Ok(id) => id,
                    Err(err) => {
                        tracing::warn!(
                            path = %persisted.primary_path,
                            error = %err,
                            "failed to restore Thing mount; continuing"
                        );
                        continue;
                    }
                },
            },
        };

        for alias in &persisted.aliases {
            if bus.paths().resolve(alias).is_none() {
                if let Err(err) = bus.paths().mount_alias(runtime_id, alias.clone()) {
                    tracing::warn!(
                        alias = %alias,
                        error = %err,
                        "failed to restore Thing alias; continuing"
                    );
                }
            }
        }

        report.thing_id_map.insert(persisted.thing_id, runtime_id);
        restored_mounts.push((persisted, runtime_id));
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
        bus.grants().register_household(principal.principal.clone(), principal.role);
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
        let mut grant: Grant = grant;
        let is_thing_pinned = grant.target.is_thing_pinned();
        if let GrantTarget::Thing(persisted_id) = grant.target {
            if let Some(runtime_id) = report.thing_id_map.get(&persisted_id) {
                grant.target = GrantTarget::Thing(*runtime_id);
            } else if !known_ids.contains(&persisted_id) {
                tracing::warn!(
                    grant_id = %grant.id,
                    persisted_thing_id = %persisted_id,
                    "persisted Thing-pinned Grant names a device the hub no longer knows"
                );
            }
        }

        // Preserve pre-restart authorization for already-known Things: a daemon reboot
        // mints fresh in-memory mount timestamps, which would otherwise make totem-core
        // treat previously authorized Things as brand-new hardware on Critical schemas.
        // Pinning a derived copy ONLY for persisted mounts whose `created_at <= grant.created_at`
        // keeps brand-new post-boot Critical hardware strictly protected by `NewThingOnProtectedGrant`,
        // while monotone `Deny` grants still override every `Allow`.
        let mut derived_pins = Vec::new();
        if !is_thing_pinned && grant.effect == GrantEffect::Allow {
            for (persisted, runtime_id) in &restored_mounts {
                if persisted.created_at <= grant.created_at
                    && grant
                        .target
                        .matches(persisted.thing_id, &persisted.primary_path)
                {
                    let mut pinned = grant.clone();
                    pinned.id = Uuid::now_v7();
                    pinned.target = GrantTarget::Thing(*runtime_id);
                    pinned.parent_grant_id = Some(grant.id);
                    derived_pins.push(pinned);
                }
            }
        }

        match bus.grants().add_grant(grant) {
            Ok(_) => {
                report.grants_restored += 1;
                for pinned in derived_pins {
                    let _ = bus.grants().add_grant(pinned);
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "skipped Grant that the bus refused on restore")
            }
        }
    }

    report.flows = store.list_flows()?;
    report.scenes = store.list_scenes()?;
    Ok(report)
}
