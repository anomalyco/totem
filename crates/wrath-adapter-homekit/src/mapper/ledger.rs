//! Projection state that must survive discovery gaps and changes to rule order.

use super::*;
use crate::store::PersistedLabel;

impl PersistedLabel {
    pub(super) fn accessory_label(&self, id: ThingId) -> crate::labels::AccessoryLabel {
        crate::labels::AccessoryLabel {
            name: self.name.clone(),
            manufacturer: self.manufacturer.clone(),
            model: self.model.clone(),
            serial_number: crate::labels::serial_number(id),
        }
    }
}

impl PersistedAidEntry {
    // A legacy assignment reserves its AID, but cannot be projected until first sight.
    fn placeholder(&self) -> Option<ThingRecord> {
        let parse = |names: &[String]| {
            names
                .iter()
                .map(SchemaName::parse)
                .collect::<Result<Vec<_>, _>>()
                .ok()
        };
        Some(ThingRecord {
            thing_id: self.thing_id,
            primary_path: Path::new(self.primary_path.as_ref()?).ok()?,
            schemas_emitted: parse(&self.schemas_emitted)?,
            schemas_accepted: parse(&self.schemas_accepted)?,
            aliases: Vec::new(),
            owner: None,
            created_at: Default::default(),
            mount_timestamps: BTreeMap::new(),
        })
    }

    pub(super) fn record(&mut self, rec: &ThingRecord, label: &crate::labels::AccessoryLabel) {
        self.primary_path = Some(rec.primary_path.to_string());
        self.schemas_emitted = rec
            .schemas_emitted
            .iter()
            .map(ToString::to_string)
            .collect();
        self.schemas_accepted = rec
            .schemas_accepted
            .iter()
            .map(ToString::to_string)
            .collect();
        self.label = Some(PersistedLabel {
            name: label.name.clone(),
            manufacturer: label.manufacturer.clone(),
            model: label.model.clone(),
        });
    }

    pub(super) fn iid(&mut self, key: String) -> u64 {
        // Accessory Information permanently owns 1 through 7. Keep retired keys
        // too, so removing and later restoring a schema cannot recycle its IIDs.
        *self.iid_map.entry(key).or_insert_with(|| {
            let iid = self.next_iid.max(8);
            self.next_iid = iid + 1;
            iid
        })
    }

    // A relay gaining light features keeps its original Switch On. Its new
    // Lightbulb service still needs its own On characteristic.
    pub(super) fn keep_switch(&self, grouped: &mut Vec<(String, Vec<&CharacteristicRule>)>) {
        if self.pinned_service.as_deref() != Some(hap_uuid::SWITCH)
            || grouped.iter().any(|(kind, _)| kind == hap_uuid::SWITCH)
        {
            return;
        }
        let on = grouped
            .iter()
            .find(|(kind, _)| kind == hap_uuid::LIGHTBULB)
            .and_then(|(_, chars)| {
                chars.iter().copied().find(|ch| {
                    ch.hap_type == hap_uuid::ON && ch.state_schema.as_str() == "switch@1"
                })
            });
        if let Some(on) = on {
            grouped.push((hap_uuid::SWITCH.to_owned(), vec![on]));
        }
    }

    pub(super) fn service_type(
        &self,
        rule: &SchemaProjectionRule,
        rec: &ThingRecord,
        name: &str,
    ) -> String {
        match (rule.name.as_str(), self.pinned_service.as_deref()) {
            ("switch", Some(kind @ (hap_uuid::SWITCH | hap_uuid::LIGHTBULB)))
                if rule.service_type == hap_uuid::SWITCH =>
            {
                kind.to_owned()
            }
            ("switch", _)
                if rule.service_type == hap_uuid::SWITCH && switch_controls_light(rec, name) =>
            {
                hap_uuid::LIGHTBULB.to_owned()
            }
            _ => norm_hap_type(&rule.service_type),
        }
    }
}

impl BridgeMapper {
    /// All reservations, including absent devices, in stable order for
    /// [`PairingStore::commit_topology`].
    pub fn ledger(&self) -> Vec<PersistedAidEntry> {
        let mut entries: Vec<_> = self.ledger.values().cloned().collect();
        entries.sort_by_key(|entry| entry.aid);
        entries
    }

    pub(super) fn placeholders(&mut self, records: &[ThingRecord]) -> Vec<ThingRecord> {
        self.hydrating.clear();
        if !self.persist_aids || !self.mode.is_bridge() {
            return Vec::new();
        }
        let mounted: HashSet<_> = records.iter().map(|rec| rec.thing_id).collect();
        let mounted_paths: HashSet<_> = records.iter().map(|rec| rec.primary_path.as_str()).collect();
        let superseded: Vec<_> = self
            .ledger
            .values()
            .filter(|entry| {
                !mounted.contains(&entry.thing_id)
                    && entry
                        .primary_path
                        .as_deref()
                        .is_some_and(|path| mounted_paths.contains(path))
            })
            .map(|entry| (entry.thing_id, entry.aid))
            .collect();
        if !superseded.is_empty() {
            let ledger = Arc::make_mut(&mut self.ledger);
            for (thing_id, aid) in superseded {
                ledger.remove(&thing_id);
                self.cached_values.remove(&thing_id);
                self.pending_aid_writes.push(PendingAidWrite::Remove {
                    thing_id: Some(thing_id),
                    aid,
                });
            }
        }
        let missing: Vec<_> = self
            .ledger
            .values()
            .filter(|entry| !mounted.contains(&entry.thing_id))
            .filter_map(PersistedAidEntry::placeholder)
            .collect();
        self.hydrating
            .extend(missing.iter().map(|rec| rec.thing_id));
        missing
    }

    pub(crate) fn is_placeholder(&self, id: ThingId) -> bool {
        self.hydrating.contains(&id)
    }

    pub(crate) fn is_live(&self, id: ThingId) -> bool {
        !self.is_placeholder(id) && self.aid_for_thing(id).is_some()
    }

    pub(crate) fn is_hydrating(&self, aid: u64) -> bool {
        self.accessories
            .get(&aid)
            .and_then(|acc| acc.thing_id)
            .is_some_and(|id| self.is_placeholder(id))
    }

    pub(super) fn allocate_aid(&mut self, active: &HashSet<ThingId>) -> Option<u64> {
        let reserved: HashSet<_> = self.ledger.values().map(|entry| entry.aid).collect();
        let free = (self.next_aid..=MAX_BRIDGED_AID)
            .chain(MIN_BRIDGED_AID..self.next_aid)
            .find(|aid| !reserved.contains(aid));
        if let Some(aid) = free {
            self.next_aid = self.next_aid.max(aid + 1);
            return Some(aid);
        }
        // A persistent mapper never evicts a projectable accessory, even while
        // absent. Once full, it may still reclaim legacy or unreadable entries
        // that cannot be projected or matched by an exclude rule.
        let old = self
            .ledger
            .values()
            .filter(|entry| {
                !active.contains(&entry.thing_id)
                    && (!self.persist_aids || entry.placeholder().is_none())
            })
            .min_by_key(|entry| entry.aid)?
            .thing_id;
        let removed = Arc::make_mut(&mut self.ledger).remove(&old)?;
        if self.persist_aids {
            self.pending_aid_writes.push(PendingAidWrite::Remove {
                thing_id: Some(old),
                aid: removed.aid,
            });
        }
        Some(removed.aid)
    }
}
