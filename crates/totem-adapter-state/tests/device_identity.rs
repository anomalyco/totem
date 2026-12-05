//! A device has the same id after the hub restarts: the state store keeps every identity the
//! bus learns, as it learns it, and hands them back before anything mounts again.
//!
//! - A device an integration mounts, restarted over the same database file, takes its id back,
//!   and a grant pinned to it still matches.
//! - Forgetting a device's identity (its integration was removed) is kept too.
//! - A database written before identities were kept on their own carries the ids it had in
//!   `thing_mounts` over.

use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use totem_adapter_state::{restore_state_into_bus, PersistedThingMount, StateStorage, StateStore};
use totem_core::{
    EventBus, IdentityJournal, Path, PrincipalId, SchemaName, ThingId,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "totem-identity-test-{label}-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn storage(&self) -> StateStorage {
        StateStorage::SqliteFile(self.0.join("state.db"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn path(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

/// One hub boot over `storage`: restore, then attach the journal, as the daemon does.
fn boot(storage: &StateStorage) -> (Arc<StateStore>, Arc<EventBus>) {
    let store = Arc::new(StateStore::open(storage).expect("open store"));
    let bus = EventBus::new("identity-test");
    restore_state_into_bus(&store, &bus).expect("restore");
    bus.paths()
        .set_identity_journal(Arc::clone(&store) as Arc<dyn IdentityJournal>);
    (store, bus)
}

#[test]
fn a_device_has_the_same_id_after_the_hub_restarts() {
    let dir = TempDir::new("restart");
    let helpers = principal("/adapters/helpers");
    let lamp = path("/helpers/lamp");
    let switch = SchemaName::parse("switch@1").unwrap();

    let (store, bus) = boot(&dir.storage());
    let first = bus
        .paths()
        .register_owned(lamp.clone(), vec![switch.clone()], vec![switch.clone()], helpers.clone())
        .unwrap();
    let first_mounted = bus.paths().mounted_at(first, &lamp).unwrap();
    drop(bus);
    drop(store);

    let (_store, bus) = boot(&dir.storage());
    // Nothing is mounted before its owner mounts it: a stopped integration lists nothing.
    assert_eq!(bus.paths().resolve(&lamp), None);
    let again = bus
        .paths()
        .register_owned(lamp.clone(), vec![switch.clone()], vec![switch], helpers)
        .unwrap();
    assert_eq!(again, first, "a restart must not give a device a new id");
    assert_eq!(bus.paths().mounted_at(first, &lamp), Some(first_mounted));
}

#[test]
fn a_forgotten_identity_stays_forgotten_after_a_restart() {
    let dir = TempDir::new("forget");
    let wled = principal("/adapters/wled");
    let strip = path("/wled/strip");

    let (store, bus) = boot(&dir.storage());
    let first = bus
        .paths()
        .register_owned(strip.clone(), vec![], vec![], wled.clone())
        .unwrap();
    bus.paths().unmount_owned_by(&wled);
    assert_eq!(bus.paths().forget_owned_by(&wled), vec![strip.clone()]);
    drop(bus);
    drop(store);

    let (store, bus) = boot(&dir.storage());
    assert!(store.list_identities().unwrap().is_empty());
    let next = bus
        .paths()
        .register_owned(strip, vec![], vec![], wled)
        .unwrap();
    assert_ne!(next, first);
}

#[test]
fn ids_kept_before_this_store_had_identities_are_carried_over() {
    let dir = TempDir::new("migrate");
    let lamp = path("/zones/alpha/lamp");
    let id = ThingId::mint();
    {
        let store = StateStore::open(&dir.storage()).unwrap();
        store
            .upsert_thing_mount(&PersistedThingMount {
                thing_id: id,
                primary_path: lamp.clone(),
                aliases: Vec::new(),
                schemas_emitted: Vec::new(),
                schemas_accepted: Vec::new(),
                owner: None,
                created_at: Utc::now(),
            })
            .unwrap();
        // An older store had no identity table at all.
        drop(store);
        let conn = rusqlite::Connection::open(dir.0.join("state.db")).unwrap();
        conn.execute_batch("DROP TABLE thing_identities;").unwrap();
    }
    let (store, bus) = boot(&dir.storage());
    assert_eq!(
        store.list_identities().unwrap().first().map(|(p, k)| (p.clone(), k.thing_id)),
        Some((lamp.clone(), id))
    );
    assert_eq!(bus.paths().resolve(&lamp), Some(id));
}
