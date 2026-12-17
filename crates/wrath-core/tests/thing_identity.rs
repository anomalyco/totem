//! A device keeps its identity: the same owner mounting the same path again gets the same
//! `ThingId` back, across its integration being turned off and on and across a hub restart.
//!
//! - Off and on in one process: `unmount_owned_by` then `register_owned` at the same path.
//! - A restart: a new `PathTree` seeded from what the old one's journal recorded.
//! - Another owner, a forgotten identity, and replaced hardware all get a new identity.
//! - A Thing that comes back keeps its first mount time, so a grant written after it first
//!   appeared does not treat it as newly mounted.

use std::sync::Arc;

use parking_lot::Mutex;
use wrath_core::{IdentityJournal, KnownThing, Path, PathTree, PrincipalId};

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn owner(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

/// Records every journal call, in order, the way the hub's state store keeps them.
#[derive(Default)]
struct Recorded(Mutex<Vec<(Path, Option<KnownThing>)>>);

impl IdentityJournal for Recorded {
    fn record(&self, path: &Path, known: Option<&KnownThing>) {
        self.0.lock().push((path.clone(), known.cloned()));
    }
}

impl Recorded {
    /// What a durable store would hold after replaying the calls.
    fn stored(&self) -> Vec<(Path, KnownThing)> {
        let mut out: std::collections::BTreeMap<Path, KnownThing> = Default::default();
        for (path, known) in self.0.lock().iter() {
            match known {
                Some(known) => {
                    out.insert(path.clone(), known.clone());
                }
                None => {
                    out.remove(path);
                }
            }
        }
        out.into_iter().collect()
    }
}

#[test]
fn turning_an_integration_off_and_on_keeps_each_device_id_and_its_first_mount_time() {
    let tree = PathTree::new();
    let helpers = owner("/adapters/helpers");
    let lamp = p("/helpers/lamp");
    let first = tree
        .register_owned(lamp.clone(), vec![], vec![], helpers.clone())
        .unwrap();
    let first_mounted = tree.mounted_at(first, &lamp).unwrap();

    let gone = tree.unmount_owned_by(&helpers);
    assert_eq!(gone, vec![(first, vec![lamp.clone()])]);
    assert_eq!(tree.resolve(&lamp), None);

    let again = tree
        .register_owned(lamp.clone(), vec![], vec![], helpers.clone())
        .unwrap();
    assert_eq!(again, first, "the same device must keep its id");
    assert_eq!(tree.resolve(&lamp), Some(first));
    assert_eq!(tree.mounted_at(first, &lamp), Some(first_mounted));
    assert_eq!(tree.list().len(), 1);
}

#[test]
fn a_restart_gives_every_device_the_id_it_had() {
    let journal = Arc::new(Recorded::default());
    let before = PathTree::new();
    before.set_identity_journal(Arc::clone(&journal) as Arc<dyn IdentityJournal>);
    let shelly = owner("/adapters/shelly-kitchen-plug");
    let plug = p("/shelly/kitchen-plug");
    let id = before
        .register_owned(plug.clone(), vec![], vec![], shelly.clone())
        .unwrap();
    let mounted = before.mounted_at(id, &plug).unwrap();

    // Remounting the same identity changes nothing worth writing.
    before.unmount_owned_by(&shelly);
    before
        .register_owned(plug.clone(), vec![], vec![], shelly.clone())
        .unwrap();
    let calls = journal.0.lock().clone();
    assert_eq!(calls.len(), 1, "{calls:?}");

    let after = PathTree::new();
    for (path, known) in journal.stored() {
        after.remember(path, known);
    }
    let restarted = after
        .register_owned(plug.clone(), vec![], vec![], shelly)
        .unwrap();
    assert_eq!(restarted, id);
    assert_eq!(after.mounted_at(id, &plug), Some(mounted));
}

#[test]
fn another_owner_a_forgotten_identity_and_new_hardware_each_get_a_new_id() {
    let journal = Arc::new(Recorded::default());
    let tree = PathTree::new();
    tree.set_identity_journal(Arc::clone(&journal) as Arc<dyn IdentityJournal>);
    let wled = owner("/adapters/wled");
    let strip = p("/wled/strip");
    let first = tree
        .register_owned(strip.clone(), vec![], vec![], wled.clone())
        .unwrap();
    tree.unmount_owned_by(&wled);

    // Another owner at the same path never inherits the identity.
    let other = owner("/adapters/other");
    let stranger = tree
        .register_owned(strip.clone(), vec![], vec![], other.clone())
        .unwrap();
    assert_ne!(stranger, first);
    tree.unmount_owned_by(&other);
    // ...and the path now names the stranger, so the first owner does not get `first` back.
    let back = tree
        .register_owned(strip.clone(), vec![], vec![], wled.clone())
        .unwrap();
    assert_ne!(back, first);
    assert_ne!(back, stranger);

    // Forgetting is what removing an integration does: the next mount is a new device.
    tree.unmount_owned_by(&wled);
    assert_eq!(tree.forget_owned_by(&wled), vec![strip.clone()]);
    assert_eq!(tree.known(&strip), None);
    let fresh = tree
        .register_owned(strip.clone(), vec![], vec![], wled.clone())
        .unwrap();
    assert_ne!(fresh, back);

    // A mounted identity is never forgotten.
    assert!(tree.forget_owned_by(&wled).is_empty());

    // Replacing the hardware is a new identity for good.
    let replaced = tree.replace_hardware(&strip).unwrap();
    assert_eq!(replaced.previous_id, fresh);
    tree.unmount_owned_by(&wled);
    let remounted = tree
        .register_owned(strip.clone(), vec![], vec![], wled)
        .unwrap();
    assert_eq!(remounted, replaced.new_id);

    let stored = journal.stored();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].1.thing_id, replaced.new_id);
}

#[test]
fn a_renamed_path_takes_its_identity_with_it() {
    let tree = PathTree::new();
    let hue = owner("/adapters/hue");
    let from = p("/hue/lamp-1");
    let to = p("/hue/desk-lamp");
    let id = tree
        .register_owned(from.clone(), vec![], vec![], hue.clone())
        .unwrap();
    tree.rename(&from, to.clone()).unwrap();
    assert_eq!(tree.known(&from), None);
    assert_eq!(tree.known(&to).map(|known| known.thing_id), Some(id));
    tree.unmount_owned_by(&hue);
    assert_eq!(
        tree.register_owned(to, vec![], vec![], hue.clone()).unwrap(),
        id
    );
    assert_ne!(
        tree.register_owned(from, vec![], vec![], hue).unwrap(),
        id
    );
}

#[test]
fn a_remembered_identity_never_displaces_a_live_mount() {
    let tree = PathTree::new();
    let a = owner("/adapters/a");
    let path = p("/a/one");
    let live = tree
        .register_owned(path.clone(), vec![], vec![], a.clone())
        .unwrap();
    let stale = KnownThing {
        thing_id: wrath_core::ThingId::mint(),
        owner: Some(a),
        since: chrono::Utc::now(),
    };
    tree.remember(path.clone(), stale);
    assert_eq!(tree.known(&path).map(|known| known.thing_id), Some(live));
}

#[test]
fn restore_and_reclaim_do_not_rewrite_unchanged_mounts() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wrath_core::{MountJournal, SchemaName, ThingRecord};

    #[derive(Default)]
    struct Writes(AtomicUsize);

    impl MountJournal for Writes {
        fn record_mount(&self, _: &ThingRecord) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn remove_mount(&self, _: &Path) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let tree = PathTree::new();
    let writes = Arc::new(Writes::default());
    tree.set_mount_journal(writes.clone());
    let path = p("/lights/desk");
    let alias = p("/office/lamp");
    let adapter = owner("/adapters/lights");
    let known = KnownThing {
        thing_id: wrath_core::ThingId::mint(),
        owner: Some(adapter.clone()),
        since: chrono::Utc::now(),
    };
    tree.remember(path.clone(), known.clone());
    let id = tree
        .restore_owned_unclaimed(path.clone(), vec![], vec![], adapter.clone(), vec![alias.clone()])
        .unwrap();
    assert_eq!(id, known.thing_id);
    assert_eq!(tree.get(id).unwrap().created_at, known.since);
    assert!(!tree.is_claimed(id));
    assert!(tree
        .register_owned(alias.clone(), vec![], vec![], adapter.clone())
        .is_err());
    assert!(!tree.is_claimed(id));
    for _ in 0..2 {
        assert_eq!(
            tree.register_owned(path.clone(), vec![], vec![], adapter.clone())
                .unwrap(),
            id
        );
        assert!(tree.is_claimed(id));
    }
    assert_eq!(writes.0.load(Ordering::Relaxed), 0);
    tree.register_owned(
        path.clone(),
        vec![],
        vec![SchemaName::parse("switch@1").unwrap()],
        adapter.clone(),
    )
    .unwrap();
    tree.clear_claims_for_owner(&adapter);
    assert_eq!(writes.0.load(Ordering::Relaxed), 1);
    assert_eq!(tree.unmount_unclaimed_owned_by(&adapter).len(), 1);
    assert_eq!(writes.0.load(Ordering::Relaxed), 2);
    assert_eq!(tree.known(&path), Some(known));
    assert!(tree.resolve(&alias).is_none());
}
