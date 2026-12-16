//! One owner for all routes to a mount, including facts waiting on a grant.
use super::*;

#[derive(Debug)]
struct MountedBinding {
    binding: ThingBinding,
    pending_critical: BTreeMap<SchemaName, Event>,
}

#[derive(Debug, Default)]
pub(super) struct Mounts {
    by_key: HashMap<String, MountedBinding>,
    ha_id_to_key: HashMap<String, String>,
    thing_id_to_key: HashMap<ThingId, String>,
    path_to_key: HashMap<Path, String>,
}

impl Mounts {
    pub(super) fn len(&self) -> usize {
        self.by_key.len()
    }

    pub(super) fn by_thing(&self, id: ThingId) -> Option<&ThingBinding> {
        self.binding(self.thing_id_to_key.get(&id)?)
    }

    pub(super) fn binding(&self, key: &str) -> Option<&ThingBinding> {
        self.by_key.get(key).map(|mounted| &mounted.binding)
    }

    pub(super) fn key_for(&self, ha_id: &str) -> Option<&str> {
        self.ha_id_to_key.get(ha_id).map(String::as_str)
    }

    pub(super) fn resolve(&self, ha_id: &str, canonical: &str) -> Option<String> {
        if self.by_key.contains_key(canonical) {
            Some(canonical.to_owned())
        } else {
            self.key_for(ha_id).map(str::to_owned)
        }
    }

    pub(super) fn owner(&self, path: &Path) -> Option<&String> {
        self.path_to_key.get(path)
    }

    fn take(&mut self, key: &str) -> Option<MountedBinding> {
        let mounted = self.by_key.remove(key)?;
        self.ha_id_to_key.remove(&mounted.binding.ha_id);
        self.thing_id_to_key.remove(&mounted.binding.thing_id);
        self.path_to_key.remove(&mounted.binding.path);
        Some(mounted)
    }

    pub(super) fn retire(&mut self, ha_id: &str) -> Option<ThingBinding> {
        let key = self.ha_id_to_key.get(ha_id)?.clone();
        Some(self.take(&key)?.binding)
    }

    // Preserve pending facts only across moves of the very same Thing. A new mount
    // starts empty, even if it reuses the old wire id, path or stable key.
    pub(super) fn put(&mut self, previous: Option<&str>, key: String, binding: ThingBinding) {
        if previous == Some(&key) {
            if let Some(mounted) = self.by_key.get_mut(&key) {
                if mounted.binding.thing_id == binding.thing_id
                    && mounted.binding.path == binding.path
                    && mounted.binding.ha_id == binding.ha_id
                {
                    mounted.binding = binding;
                    return;
                }
            }
        }
        let pending_critical = previous
            .and_then(|old| self.take(old))
            .filter(|old| old.binding.thing_id == binding.thing_id)
            .map(|old| old.pending_critical)
            .unwrap_or_default();
        self.take(&key);
        self.retire(&binding.ha_id);
        if let Some(old) = self.thing_id_to_key.get(&binding.thing_id).cloned() {
            self.take(&old);
        }
        if let Some(old) = self.path_to_key.get(&binding.path).cloned() {
            self.take(&old);
        }
        self.ha_id_to_key.insert(binding.ha_id.clone(), key.clone());
        self.thing_id_to_key.insert(binding.thing_id, key.clone());
        self.path_to_key.insert(binding.path.clone(), key.clone());
        self.by_key.insert(
            key,
            MountedBinding {
                binding,
                pending_critical,
            },
        );
    }

    pub(super) fn defer(&mut self, event: Event) {
        if let Some(key) = self.thing_id_to_key.get(&event.thing_id) {
            if let Some(mount) = self.by_key.get_mut(key) {
                mount.pending_critical.insert(event.schema.clone(), event);
            }
        }
    }

    pub(super) fn delivered(&mut self, event: &Event) {
        if let Some(key) = self.thing_id_to_key.get(&event.thing_id) {
            if let Some(mount) = self.by_key.get_mut(key) {
                mount.pending_critical.remove(&event.schema);
            }
        }
    }

    pub(super) fn retry(&mut self, mut emit: impl FnMut(&ThingBinding, &Event) -> bool) {
        for mount in self.by_key.values_mut() {
            mount
                .pending_critical
                .retain(|_, event| !emit(&mount.binding, event));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moving_preserves_pending_but_remount_and_retirement_drop_it() {
        let mut mounts = Mounts::default();
        let mut binding = ThingBinding {
            thing_id: ThingId::mint(),
            path: Path::new("/test/a").unwrap(),
            ha_id: "lock.unit".into(),
            domain: HaDomain::Lock,
            temperature_unit: None,
            supports_brightness: false,
            base_area: None,
            base_leaf: "unit".into(),
        };
        let old = binding.thing_id;
        let path = binding.path.clone();
        mounts.put(None, "id:lock.unit".into(), binding.clone());
        let fact = Event::fact(
            old,
            path.clone(),
            schema_lock(),
            json!({}),
            PrincipalId::root(),
            Origin::Adapter,
        );
        mounts.defer(fact.clone());
        binding.path = Path::new("/test/b").unwrap();
        mounts.put(Some("id:lock.unit"), "uid:lock:x".into(), binding.clone());
        assert_eq!(mounts.by_key["uid:lock:x"].pending_critical.len(), 1);
        assert!(mounts.owner(&path).is_none());
        binding.thing_id = old.mint_replacement();
        mounts.put(None, "uid:lock:x".into(), binding.clone());
        assert!(mounts.by_thing(old).is_none());
        mounts.retry(|_, _| panic!("old fact survived replacement"));
        mounts.defer(fact);
        mounts.retry(|_, _| panic!("late fact routed to replacement"));
        mounts.defer(Event::fact(
            binding.thing_id,
            binding.path.clone(),
            schema_lock(),
            json!({}),
            PrincipalId::root(),
            Origin::Adapter,
        ));
        mounts.retire("lock.unit");
        mounts.retry(|_, _| panic!("retired fact retried"));
        assert!(mounts.owner(&binding.path).is_none());
        assert!(mounts.by_thing(binding.thing_id).is_none());
    }
}
