//! Reconcile restored device owners against the same settings used to start integrations.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    BuiltinIntegration, EventBus, PrincipalId, StartedByIntegration, StartupRestoreReport,
};
use crate::managed::MergeReport;

/// `true` when `owner` is one of the Adapters the app-managed integration `id` runs: its own
/// (`/adapters/<id>`), a child of it, or, for an integration that runs one Adapter per device,
/// a device's (`/adapters/<id>-<device>`).
pub(super) fn integration_owns(id: &str, owner: &PrincipalId) -> bool {
    let base = format!("/adapters/{}", id.replace('_', "-"));
    let raw = owner.as_str();
    raw == base
        || raw.strip_prefix(base.as_str()).is_some_and(|rest| {
            rest.starts_with('/')
                || (rest.starts_with('-') && crate::catalog::runs_one_adapter_per_device(id))
        })
}

/// Seed retirement even if an adapter fails before its first successful launch.
/// A broken settings file or an unknown principal is not evidence of removal.
pub(super) fn restored_owners(
    bus: &EventBus,
    merge: &MergeReport,
    report: &mut StartupRestoreReport,
) -> StartedByIntegration {
    let mut started = BTreeMap::<String, BTreeSet<PrincipalId>>::new();
    let owners: BTreeSet<_> = report
        .thing_id_map
        .values()
        .filter_map(|id| bus.paths().owner_of(*id))
        .collect();
    // One id can appear in all three sources. Only distinct matches are ambiguous.
    let ids: BTreeSet<_> = merge
        .config
        .integrations
        .keys()
        .chain(merge.managed.keys())
        .map(String::as_str)
        .chain(BuiltinIntegration::IDS.iter().copied())
        .collect();
    for owner in owners {
        let mut matches = ids
            .iter()
            .copied()
            .filter(|id| integration_owns(id, &owner));
        let (Some(id), None) = (matches.next(), matches.next()) else {
            continue;
        };
        let keep = crate::managed::section_enabled(&merge.config, id)
            || merge
                .managed
                .get(id)
                .is_some_and(|entry| entry.problem.is_some());
        if keep {
            started.entry(id.to_owned()).or_default().insert(owner);
        } else {
            for (thing, _) in bus.paths().unmount_unclaimed_owned_by(&owner) {
                report.thing_id_map.remove(&thing);
            }
        }
    }
    report.things_restored = report.thing_id_map.len();
    std::sync::Arc::new(started.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::DaemonConfig, driver::DriverSettings, managed::merge_files};
    use wrath_core::Path;

    #[test]
    fn overlapping_integration_ids_leave_restored_devices_alone() {
        let mut config = DaemonConfig::default();
        config.integrations.insert(
            "camera-porch".into(),
            DriverSettings {
                enabled: false,
                fields: Default::default(),
            },
        );
        let merge = merge_files(&config, vec![], |_| None);
        let bus = EventBus::new("restore");
        let owner = PrincipalId::new("/adapters/camera-porch").unwrap();
        let path = Path::new("/porch/camera").unwrap();
        let id = bus
            .paths()
            .register_owned(path.clone(), vec![], vec![], owner.clone())
            .unwrap();
        bus.paths().clear_claims_for_owner(&owner);
        let mut report = StartupRestoreReport::default();
        report.thing_id_map.insert(id, id);

        let started = restored_owners(&bus, &merge, &mut report);
        assert!(started.lock().unwrap().is_empty());
        assert_eq!(report.things_restored, 1);
        assert_eq!(bus.paths().resolve(&path), Some(id));
    }
}
