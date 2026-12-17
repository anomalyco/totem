//! Claims belong to one launch of the exact owner. Only retirement includes children.

use super::{
    principal_is_or_descends_from, CoreError, KernelPathState, Path, PrincipalId, SchemaName,
    ThingId,
};

impl KernelPathState {
    /// Restores a remembered Thing without giving it a live request handler.
    pub fn restore_owned_unclaimed(
        &mut self,
        path: Path,
        emitted: Vec<SchemaName>,
        accepted: Vec<SchemaName>,
        owner: PrincipalId,
    ) -> Result<ThingId, CoreError> {
        let known = self
            .known_identity(&path, Some(&owner))
            .cloned()
            .ok_or_else(|| CoreError::Denied(format!("no matching identity for '{path}'")))?;
        let id = self.register(
            path,
            emitted,
            accepted,
            Some(owner),
            known.thing_id,
            known.since,
        )?;
        self.unclaimed.insert(id);
        Ok(id)
    }

    /// A mounted Thing can take requests only while its owner claims it.
    pub fn is_claimed(&self, id: ThingId) -> bool {
        self.has_mounts(id) && !self.unclaimed.contains(&id)
    }

    /// An owner's stopped launch leaves its devices listed until explicitly retired.
    pub fn clear_claims_for_owner(&mut self, owner: &PrincipalId) {
        self.unclaimed.extend(
            self.id_to_paths
                .keys()
                .copied()
                .filter(|id| self.things[id].owner.as_ref() == Some(owner)),
        );
    }

    /// Removes only this owner's devices missing from its first full listing.
    pub fn unmount_unclaimed_owned_by(&mut self, owner: &PrincipalId) -> Vec<(ThingId, Vec<Path>)> {
        let missing = self
            .unclaimed
            .iter()
            .copied()
            .filter(|id| self.things[id].owner.as_ref() == Some(owner))
            .collect();
        self.unmount_all(missing)
    }

    /// Unmounts every path of every Thing whose registered owner is `owner` or a child
    /// principal derived from it (`<owner>/<child>`), and returns each such Thing with the
    /// paths it lost, ordered by `ThingId`.
    ///
    /// Only mounts go: every record keeps its immutable `ThingId` (Invariant 1), and the
    /// identity stays remembered, so the same owner registering the same path again gets the
    /// same Thing back (its Adapter was stopped and started again). Another owner
    /// never does; [`Self::forget_owned_by`] makes the next registration a new identity.
    /// Things with no mount left are not returned. The caller drops the retained state of
    /// each returned Thing.
    pub fn unmount_owned_by(&mut self, owner: &PrincipalId) -> Vec<(ThingId, Vec<Path>)> {
        let owned: Vec<ThingId> = self
            .things
            .values()
            .filter(|record| {
                record
                    .owner
                    .as_ref()
                    .is_some_and(|recorded| principal_is_or_descends_from(recorded, owner))
            })
            .map(|record| record.thing_id)
            .collect();
        self.unmount_all(owned)
    }

    fn unmount_all(&mut self, owned: Vec<ThingId>) -> Vec<(ThingId, Vec<Path>)> {
        let mut unmounted = Vec::new();
        for thing_id in owned {
            let paths = self.paths_for(thing_id);
            if paths.is_empty() {
                continue;
            }
            // Drop aliases before the primary so retirement never promotes an alias.
            let primary = self.things[&thing_id].primary_path.clone();
            for path in paths.iter().filter(|path| **path != primary) {
                let _ = self.unmount(path);
            }
            if paths.contains(&primary) {
                let _ = self.unmount(&primary);
            }
            unmounted.push((thing_id, paths));
        }
        unmounted
    }
}
