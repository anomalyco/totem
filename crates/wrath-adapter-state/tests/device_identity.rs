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
use wrath_adapter_state::{restore_state_into_bus, PersistedThingMount, StateStorage, StateStore};
use wrath_core::{
    EventBus, IdentityJournal, Path, PrincipalId, SchemaName, ThingId,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wrath-identity-test-{label}-{}",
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

#[test]
fn protection_is_restored_before_remount_and_applies_to_aliases() {
    use wrath_core::{Event, Origin, Schema, safety::HazardClass};
    let dir = TempDir::new("protected");
    let owner = principal("/adapters/helpers");
    let load = path("/helpers/load");
    let switch = SchemaName::parse("switch@1").unwrap();
    let mount = |bus: &EventBus| {
        bus.schemas().register(Schema::new(switch.clone(), serde_json::json!({}))).unwrap();
        bus.paths().register_owned(load.clone(), vec![switch.clone()], vec![switch.clone()], owner.clone()).unwrap()
    };
    let id = {
        let (store, bus) = boot(&dir.storage());
        let id = mount(&bus);
        store.set_protected_load(&bus, id, true).unwrap();
        id
    };
    let (store, bus) = boot(&dir.storage());
    assert_eq!(id, mount(&bus));
    let alias = path("/home/load");
    bus.paths().mount_alias(id, alias.clone()).unwrap();
    let command = Event::request(id, alias, switch.clone(), serde_json::json!({"on":false}),
        5000, PrincipalId::root(), Origin::Human);
    assert_eq!(bus.preview(command.clone()).unwrap().hazard, HazardClass::ProtectedLoad);
    store.set_protected_load(&bus, id, false).unwrap();
    assert_eq!(bus.preview(command).unwrap().hazard, HazardClass::Normal);
    assert!(store.protected_loads().unwrap().is_empty());
}

#[tokio::test]
async fn hub_raw_commands_respect_native_units_and_reported_limits() {
    use wrath_core::{Event, Origin, Schema, safety::{ActionGate, PolicyRefusal}};
    let (_, bus) = boot(&StateStorage::InMemory);
    wrath_core::household::grant_owner_access(bus.grants()).unwrap();
    for (raw, field, bad, good) in [
        ("thermostat@1", "target_celsius", 36., 35.),
        ("color_temp@1", "kelvin", 10001., 10000.),
        ("brightness@1", "level", 1.1, 1.),
        ("brightness.request@1", "level", 101., 100.),
        ("helper.number.request@1", "value", 21., 20.),
    ] {
        let schema = SchemaName::parse(raw).unwrap();
        let target = path(&format!("/home/{}", schema.family()));
        bus.schemas().register(Schema::new(schema.clone(), serde_json::json!({}))).unwrap();
        let id = bus.paths().register(target.clone(), vec![], vec![schema.clone()]).unwrap();
        if raw == "helper.number.request@1" {
            let report = SchemaName::parse("helper.number@1").unwrap();
            bus.schemas().register(Schema::new(report.clone(), serde_json::json!({})).with_retained(true)).unwrap();
            bus.emit(Event::fact(id, target.clone(), report, serde_json::json!({"min": 10,"max":20}),
                PrincipalId::root(), Origin::Human)).unwrap();
        }
        let change = |value: f64| Event::request(id, target.clone(), schema.clone(), serde_json::json!({(field):value}), 5000,
            PrincipalId::root(), Origin::Human);
        let command = change(bad);
        let preview = bus.preview(command.clone()).unwrap();
        assert_eq!(preview.gate, ActionGate::Refuse { refusal: PolicyRefusal::ValueOutOfRange }, "{raw}");
        let answer = bus.request(command.clone()).await.unwrap();
        assert!(matches!(answer.kind, wrath_core::EventKind::Rejection { reason: wrath_core::RejectionReason::Denied { .. }, .. }));
        assert_eq!(bus.preview(change(good)).unwrap().gate, ActionGate::Refuse { refusal: PolicyRefusal::NoRoute });
    }
}

#[tokio::test]
async fn installed_home_policy_keeps_external_facts_usable_for_deterministic_normal_changes() {
    use serde_json::json;
    use wrath_core::{
        safety::{ActionGate, PolicyRefusal}, BusAction, DeliveryClass, Event, EventKind, Grant,
        GrantEffect, GrantTarget, Origin, PrincipalKind, Route, RouteFilter, Schema, SchemaPattern,
        SubscriberClass,
    };

    let (_, bus) = boot(&StateStorage::InMemory);
    let grants = bus.grants();
    grants.set_policy_active(true);
    wrath_core::household::grant_owner_access(grants).unwrap();
    let feed = principal("/adapters/transcript");
    let intent = principal("/adapters/intent");
    let agent = principal("/principals/assistant");
    let ask = principal("/adapters/ask");
    let switch = SchemaName::parse("switch@1").unwrap();
    let transcript = SchemaName::parse("transcript@1").unwrap();
    for name in [&switch, &transcript] {
        bus.schemas().register(Schema::new(name.clone(), json!({}))).unwrap();
    }
    let lamp = path("/home/lamp");
    let id = bus.paths().register(lamp.clone(), vec![switch.clone()], vec![switch.clone()]).unwrap();
    let input = path("/external/speech");
    let source = bus.paths().register(input.clone(), vec![transcript.clone()], vec![]).unwrap();
    for (who, kind, action, effect) in [
        (&feed, PrincipalKind::ExternalUntrusted, BusAction::Emit, GrantEffect::Allow),
        (&agent, PrincipalKind::LlmAgent, BusAction::Request, GrantEffect::Allow),
        (&agent, PrincipalKind::LlmAgent, BusAction::Emit, GrantEffect::Allow),
        (&intent, PrincipalKind::Adapter, BusAction::Request, GrantEffect::Allow),
        (&intent, PrincipalKind::Adapter, BusAction::Receive, GrantEffect::Allow),
        (&ask, PrincipalKind::Adapter, BusAction::Request, GrantEffect::Ask),
    ] {
        grants.register_principal(who.clone(), kind, SubscriberClass::Standard);
        grants.add_grant(Grant::new(who.clone(), action,
            GrantTarget::Thing(if action == BusAction::Emit { source } else { id }),
            SchemaPattern::Any, effect, PrincipalId::root())).unwrap();
    }
    let handler = bus.subscribe(Route::new(PrincipalId::root(), SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(id), SchemaPattern::Exact(switch.clone())),
        DeliveryClass::Reliable { capacity: 8 }));
    let parent = bus.emit(Event::fact(source, input.clone(), transcript.clone(), json!({}), feed, Origin::Adapter)).unwrap();
    let change = |who: &PrincipalId| {
        let mut request = Event::request(id, lamp.clone(), switch.clone(), json!({"on":true}),
            5000, who.clone(), Origin::Human);
        request.causality.caused_by = Some(parent);
        request
    };
    assert_eq!(bus.preview(change(&intent)).unwrap().gate, ActionGate::Allow);
    let mut sent = std::pin::pin!(bus.request(change(&intent)));
    let command = tokio::select! {
        result = &mut sent => panic!("deterministic command was refused: {result:?}"),
        delivery = handler.recv() => delivery.unwrap().event,
    };
    assert!(command.provenance().tainted_by_external && !command.provenance().llm_derived);
    bus.emit(Event::response_to(&command, switch.clone(), json!({"on":true}),
        PrincipalId::root(), Origin::Human)).unwrap();
    assert!(matches!(sent.await.unwrap().kind, EventKind::Response { .. }));

    let refused = ActionGate::Refuse { refusal: PolicyRefusal::TaintedCausalChain };
    for who in [&agent, &ask] {
        assert_eq!(bus.preview(change(who)).unwrap().gate, refused);
        assert!(matches!(bus.request(change(who)).await.unwrap().kind, EventKind::Rejection { .. }));
    }
    let mut derived = Event::fact(source, input, transcript, json!({}), agent, Origin::Human);
    derived.causality.caused_by = Some(parent);
    let mut via_agent = change(&intent);
    via_agent.causality.caused_by = Some(bus.emit(derived).unwrap());
    assert_eq!(bus.preview(via_agent.clone()).unwrap().gate, refused);
    assert!(matches!(bus.request(via_agent).await.unwrap().kind, EventKind::Rejection { .. }));

    bus.protect_load(id, true).unwrap();
    assert_eq!(bus.preview(change(&intent)).unwrap().gate, refused);
    assert!(matches!(bus.request(change(&intent)).await.unwrap().kind, EventKind::Rejection { .. }));
    assert_eq!(bus.pending_ask_count(), 0);
}
