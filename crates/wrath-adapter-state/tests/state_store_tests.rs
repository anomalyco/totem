//! End-to-end tests for the durable State Adapter: file hygiene, identity-stable
//! mounts, Grant rebinding, redacted principal tokens, role defaults, Flow persistence
//! and confirmed-only Flow observation.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::json;
use wrath_adapter_flow::{
    flow_management_schemas, flow_remove_request_schema_name, flow_remove_response_schema_name,
    flow_upsert_request_schema_name, flow_upsert_response_schema_name, EmitAction,
    FlowRemoveRequest, FlowSpec, FlowUpsertRequest, TransformSpec, TriggerRoute,
};
use wrath_adapter_state::{
    restore_state_into_bus, MintedPrincipal, PersistedThingMount, PrincipalRecord, PrincipalRole, RoleGrants,
    StartupRestoreReport, StateAdapter, StateConfig, StateStorage, StateStore,
};
use wrath_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantCheck, GrantDecision,
    GrantEffect, GrantTarget, Origin, Path, PathGlob, PathTree, PrincipalId, PrincipalKind,
    Provenance, Route, RouteFilter, SafetyClass, SchemaName, SchemaPattern, SubscriberClass,
    Supervisor, ThingId,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("wrath-state-test-{label}-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn db_path(&self) -> PathBuf {
        self.0.join("state.sqlite")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn path(raw: &str) -> Path {
    Path::new(raw).expect("valid test path")
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).expect("valid test principal")
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("valid test schema")
}

fn any_glob() -> GrantTarget {
    GrantTarget::PathGlob(PathGlob::any())
}

fn sample_mount() -> PersistedThingMount {
    PersistedThingMount {
        thing_id: ThingId::mint(),
        primary_path: path("/zones/alpha/lamp"),
        aliases: vec![path("/aliases/alpha-lamp")],
        schemas_emitted: vec![schema("switch@1")],
        schemas_accepted: vec![schema("switch@1")],
        owner: Some(principal("/adapters/mqtt")),
        created_at: Utc::now(),
    }
}

fn install_role_grants(bus: &EventBus, who: &PrincipalId, role: PrincipalRole) {
    bus.grants()
        .register_principal(who.clone(), role.principal_kind(), role.subscriber_class());
    for grant in role.default_grants(who) {
        bus.grants().add_grant(grant).expect("add default grant");
    }
}

fn evaluate(
    bus: &EventBus,
    who: &PrincipalId,
    action: BusAction,
    schema_name: &SchemaName,
    safety: SafetyClass,
    mounted_at: Option<DateTime<Utc>>,
) -> GrantDecision {
    let target_path = path("/zones/alpha/thing-1");
    let check = GrantCheck {
        principal: who,
        subscriber_class: SubscriberClass::Standard,
        action,
        thing_id: ThingId::mint(),
        path: &target_path,
        schema: schema_name,
        schema_ephemeral: false,
        schema_safety: safety,
        thing_mounted_at: mounted_at,
        provenance: Provenance::from_origin(Origin::Human),
        hop_count: 1,
        now: Utc::now(),
    };
    bus.grants().evaluate(&check)
}

fn sample_flow(id: &str) -> FlowSpec {
    FlowSpec {
        id: id.to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            any_glob(),
            SchemaPattern::Family("reading".to_string()),
        )),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: path("/zones/alpha/lamp"),
            schema: schema("switch@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    }
}

async fn wait_until<F: Fn() -> bool>(condition: F) {
    for _ in 0..200 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("condition was not met before timeout");
}

fn assert_token_absent(db: &FsPath, token: &str) {
    for suffix in ["", "-wal", "-shm"] {
        let mut candidate = db.as_os_str().to_os_string();
        candidate.push(suffix);
        let candidate = PathBuf::from(candidate);
        if !candidate.exists() {
            continue;
        }
        let bytes = std::fs::read(&candidate).expect("read state file");
        assert!(
            !bytes
                .windows(token.len())
                .any(|window| window == token.as_bytes()),
            "plaintext bearer token found in {}",
            candidate.display()
        );
    }
}

#[test]
fn opens_with_secure_delete_and_0600_permissions() {
    let dir = TempDir::new("perms");
    let db = dir.db_path();
    let store = StateStore::open(&StateStorage::SqliteFile(db.clone())).expect("open store");

    assert!(store.is_secure_delete_enabled().expect("read pragma"));
    store
        .upsert_thing_mount(&sample_mount())
        .expect("write mount");
    store.checkpoint_wal().expect("checkpoint");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&db)
            .expect("db metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "state database must be 0600");

        for suffix in ["-wal", "-shm"] {
            let mut candidate = db.as_os_str().to_os_string();
            candidate.push(suffix);
            let candidate = PathBuf::from(candidate);
            if candidate.exists() {
                let mode = std::fs::metadata(&candidate)
                    .expect("sidecar metadata")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "state sidecar must be 0600");
            }
        }
    }
}

#[test]
fn persists_thing_identity_and_restores_it_into_the_bus() {
    let store = StateStore::open(&StateStorage::InMemory).expect("open store");
    let mount = sample_mount();
    store.upsert_thing_mount(&mount).expect("write mount");

    let by_path = store
        .get_thing_by_path(&mount.primary_path)
        .expect("lookup path")
        .expect("mount exists");
    assert_eq!(by_path, mount);
    assert_eq!(
        store
            .get_thing_by_id(mount.thing_id)
            .expect("lookup id")
            .expect("mount exists"),
        mount
    );
    assert_eq!(
        store.list_thing_mounts().expect("list"),
        vec![mount.clone()]
    );

    let bus = EventBus::new("restore-bus");
    let report: StartupRestoreReport =
        restore_state_into_bus(&store, &bus).expect("restore into bus");

    assert_eq!(report.things_restored, 1);
    let runtime_id = *report
        .thing_id_map
        .get(&mount.thing_id)
        .expect("identity mapped");
    assert_eq!(bus.paths().resolve(&mount.primary_path), Some(runtime_id));
    assert_eq!(bus.paths().resolve(&mount.aliases[0]), Some(runtime_id));
    assert_eq!(bus.paths().owner_of(runtime_id), mount.owner);
}

#[test]
fn sync_preserves_persisted_identity_across_restart_and_skips_system_bus() {
    let store = StateStore::open(&StateStorage::InMemory).expect("open store");
    let tree = PathTree::new();
    let lamp = path("/zones/alpha/lamp");
    let first = tree
        .register(lamp.clone(), Vec::new(), Vec::new())
        .expect("register");
    let system = tree
        .register(path("/system/bus"), Vec::new(), Vec::new())
        .expect("register system");

    assert_eq!(store.sync_paths_from_tree(&tree).expect("sync"), 1);
    assert_eq!(
        store
            .get_thing_by_path(&lamp)
            .expect("lookup")
            .expect("mount")
            .thing_id,
        first
    );
    assert!(store
        .get_thing_by_path(&path("/system/bus"))
        .expect("lookup")
        .is_none());
    assert!(store.get_thing_by_id(system).expect("lookup").is_none());

    // A daemon restart mints a fresh in-memory ThingId for the same path; the persisted
    // identity must win so Thing-pinned Grants never transfer.
    let restarted = PathTree::new();
    let second = restarted
        .register(lamp.clone(), Vec::new(), Vec::new())
        .expect("register after restart");
    assert_ne!(first, second);
    store
        .sync_paths_from_tree(&restarted)
        .expect("sync after restart");
    assert_eq!(
        store
            .get_thing_by_path(&lamp)
            .expect("lookup")
            .expect("mount")
            .thing_id,
        first
    );
    assert!(store.remove_thing_mount(&lamp).expect("remove"));
    assert!(!store.remove_thing_mount(&lamp).expect("remove again"));
}

#[test]
fn restores_thing_pinned_grants_rebound_to_the_runtime_identity() {
    let store = StateStore::open(&StateStorage::InMemory).expect("open store");
    let mount = sample_mount();
    store.upsert_thing_mount(&mount).expect("write mount");

    let owner = principal("/principals/family-1");
    store
        .mint_principal(owner.clone(), PrincipalRole::Family, "Family One")
        .expect("mint principal");
    let pinned = Grant::new(
        owner.clone(),
        BusAction::Receive,
        GrantTarget::Thing(mount.thing_id),
        SchemaPattern::Any,
        GrantEffect::Allow,
        PrincipalId::root(),
    );
    store.upsert_grant(&pinned).expect("persist grant");

    let bus = EventBus::new("grant-restore-bus");
    let report = restore_state_into_bus(&store, &bus).expect("restore");
    let runtime_id = *report
        .thing_id_map
        .get(&mount.thing_id)
        .expect("runtime identity");

    assert_eq!(bus.grants().household_role(&owner), Some(PrincipalRole::Family));
    assert_eq!(bus.grants().critical_rule(&owner), Some(PrincipalRole::Family.critical_rule()));
    let restored = bus.grants().list_for_principal(&owner);
    assert!(report.grants_restored >= 1);
    assert!(restored
        .iter()
        .any(|grant| grant.target == GrantTarget::Thing(runtime_id)));
    assert!(!restored
        .iter()
        .any(|grant| grant.target == GrantTarget::Thing(mount.thing_id)));
}

#[test]
fn minted_tokens_are_hashed_on_disk_and_never_stored_in_plaintext() {
    let dir = TempDir::new("token");
    let db = dir.db_path();
    let store = StateStore::open(&StateStorage::SqliteFile(db.clone())).expect("open store");

    let who = principal("/principals/admin-1");
    let minted: MintedPrincipal = store
        .mint_principal(who.clone(), PrincipalRole::Admin, "Admin One")
        .expect("mint");
    assert!(minted.bearer_token.starts_with("wrath_p_"));
    assert!(!format!("{minted:?}").contains(&minted.bearer_token));

    store.checkpoint_wal().expect("checkpoint");
    assert_token_absent(&db, &minted.bearer_token);

    let authenticated: PrincipalRecord = store
        .authenticate_token(&minted.bearer_token)
        .expect("authenticate")
        .expect("token valid");
    assert_eq!(authenticated.principal, who);
    assert_eq!(authenticated.role, PrincipalRole::Admin);

    assert!(store
        .authenticate_token("wrath_p_this-is-not-a-token")
        .expect("authenticate junk")
        .is_none());
    assert!(store
        .authenticate_token("")
        .expect("authenticate empty")
        .is_none());
    assert!(store
        .mint_principal(who.clone(), PrincipalRole::Admin, "Duplicate")
        .is_err());
}

#[test]
fn revocation_and_rotation_invalidate_old_tokens() {
    let store = StateStore::open(&StateStorage::InMemory).expect("open store");
    let who = principal("/principals/guest-1");
    let first = store
        .mint_principal(who.clone(), PrincipalRole::Guest, "Guest One")
        .expect("mint");

    assert!(store
        .authenticate_token(&first.bearer_token)
        .expect("auth")
        .is_some());

    let rotated = store.rotate_principal_token(&who).expect("rotate");
    assert_ne!(rotated.bearer_token, first.bearer_token);
    assert!(store
        .authenticate_token(&first.bearer_token)
        .expect("auth old")
        .is_none());
    assert!(store
        .authenticate_token(&rotated.bearer_token)
        .expect("auth new")
        .is_some());

    assert!(store.revoke_principal(&who).expect("revoke"));
    assert!(!store.revoke_principal(&who).expect("revoke again"));
    assert!(store
        .authenticate_token(&rotated.bearer_token)
        .expect("auth revoked")
        .is_none());
    assert!(store.rotate_principal_token(&who).is_err());
    assert!(store
        .list_grants_for_principal(&who)
        .expect("grants")
        .is_empty());

    let listed = store.list_principals().expect("list principals");
    assert!(listed
        .iter()
        .any(|record| record.principal == who && record.revoked));
}

#[test]
fn a_revoked_id_can_be_given_access_again_and_its_old_token_stays_dead() {
    let store = StateStore::open(&StateStorage::InMemory).expect("open store");
    let who = principal("/principals/assistant");
    let first = store
        .mint_principal(who.clone(), PrincipalRole::Agent, "Assistant")
        .expect("mint");
    assert!(store.revoke_principal(&who).expect("revoke"));

    // The same id, minted again, may now be a different role and name.
    let again = store
        .mint_principal(who.clone(), PrincipalRole::Guest, "Helper")
        .expect("mint again after a revoke");
    assert_ne!(again.bearer_token, first.bearer_token);
    assert!(!again.record.revoked);
    assert_eq!(again.record.role, PrincipalRole::Guest);
    assert!(store
        .authenticate_token(&first.bearer_token)
        .expect("auth old")
        .is_none());
    let record = store
        .authenticate_token(&again.bearer_token)
        .expect("auth new")
        .expect("the new token works");
    assert_eq!(record.display_name, "Helper");
    assert_eq!(
        store.list_grants_for_principal(&who).expect("grants").len(),
        PrincipalRole::Guest.default_grants(&who).len(),
        "the new token holds exactly its role's access"
    );
    let listed: Vec<_> = store
        .list_principals()
        .expect("list")
        .into_iter()
        .filter(|record| record.principal == who)
        .collect();
    assert_eq!(listed.len(), 1, "one record per id");
    assert!(!listed[0].revoked);

    // An active id is still never minted twice.
    assert!(store
        .mint_principal(who.clone(), PrincipalRole::Guest, "Helper")
        .is_err());
}

#[test]
fn guest_is_denied_critical_families_and_admin_is_allowed() {
    assert!(PrincipalRole::parse("guest").is_ok());
    assert!(PrincipalRole::parse("unknown").is_err());
    assert_eq!(
        PrincipalRole::Agent.principal_kind(),
        PrincipalKind::LlmAgent
    );
    assert_eq!(
        PrincipalRole::Agent.subscriber_class(),
        SubscriberClass::Agent
    );

    let bus = EventBus::new("role-bus");
    let guest = principal("/principals/guest-1");
    let admin = principal("/principals/admin-1");
    install_role_grants(&bus, &guest, PrincipalRole::Guest);
    install_role_grants(&bus, &admin, PrincipalRole::Admin);

    let mounted_before_grant = Some(Utc::now() - ChronoDuration::seconds(60));
    let lock = schema("lock@1");
    let switch = schema("switch@1");

    assert!(matches!(
        evaluate(
            &bus,
            &guest,
            BusAction::Request,
            &lock,
            SafetyClass::Critical,
            mounted_before_grant
        ),
        GrantDecision::Deny(_)
    ));
    assert!(matches!(
        evaluate(
            &bus,
            &guest,
            BusAction::Request,
            &switch,
            SafetyClass::Standard,
            mounted_before_grant
        ),
        GrantDecision::Allow { .. }
    ));
    assert!(matches!(
        evaluate(
            &bus,
            &guest,
            BusAction::Mount,
            &switch,
            SafetyClass::Standard,
            mounted_before_grant
        ),
        GrantDecision::Deny(_)
    ));
    assert!(matches!(
        evaluate(
            &bus,
            &admin,
            BusAction::Request,
            &lock,
            SafetyClass::Critical,
            mounted_before_grant
        ),
        GrantDecision::Allow { .. }
    ));
    assert!(matches!(
        evaluate(
            &bus,
            &guest,
            BusAction::Request,
            &schema("brightness@1"),
            SafetyClass::Standard,
            mounted_before_grant
        ),
        GrantDecision::Allow { .. }
    ));
}

#[test]
fn rejects_privileged_or_non_household_principal_ids_and_skips_adapter_mounts_on_sync() {
    let store = StateStore::open(&StateStorage::InMemory).expect("open store");
    for bad in [
        "/principals/root",
        "/adapters/flow",
        "/adapters/vault",
        "/system/bus",
        "/principals/nested/sub",
    ] {
        assert!(
            store
                .mint_principal(principal(bad), PrincipalRole::Guest, "Bad")
                .is_err(),
            "mint_principal must reject '{bad}'"
        );
    }

    let tree = PathTree::new();
    let _ = tree
        .register_owned(
            path("/adapters/flow"),
            Vec::new(),
            Vec::new(),
            principal("/adapters/flow"),
        )
        .expect("register flow control");
    let _ = tree
        .register_owned(
            path("/astronomy/sun"),
            Vec::new(),
            Vec::new(),
            principal("/adapters/sun"),
        )
        .expect("register adapter-owned sun");
    let household_lamp = tree
        .register(path("/rooms/study/lamp"), Vec::new(), Vec::new())
        .expect("register household lamp");

    assert_eq!(store.sync_paths_from_tree(&tree).expect("sync"), 1);
    assert!(store
        .get_thing_by_path(&path("/adapters/flow"))
        .expect("lookup")
        .is_none());
    assert!(store
        .get_thing_by_path(&path("/astronomy/sun"))
        .expect("lookup")
        .is_none());
    assert_eq!(
        store
            .get_thing_by_path(&path("/rooms/study/lamp"))
            .expect("lookup")
            .expect("lamp persisted")
            .thing_id,
        household_lamp
    );
}

#[test]
fn flows_persist_round_trip() {
    let store = StateStore::open(&StateStorage::InMemory).expect("open store");
    let spec = sample_flow("flow-round-trip");
    store.upsert_flow(&spec).expect("persist flow");
    assert_eq!(
        store.get_flow("flow-round-trip").expect("get"),
        Some(spec.clone())
    );

    let mut updated = spec.clone();
    updated.enabled = false;
    store.upsert_flow(&updated).expect("update flow");
    assert_eq!(
        store.get_flow("flow-round-trip").expect("get"),
        Some(updated.clone())
    );
    assert_eq!(store.list_flows().expect("list"), vec![updated]);

    assert!(store.remove_flow("flow-round-trip").expect("remove"));
    assert!(!store.remove_flow("flow-round-trip").expect("remove again"));

    // Restore surfaces persisted Flows for the Flow Adapter to re-install.
    store.upsert_flow(&spec).expect("persist flow");
    let bus = EventBus::new("flow-restore-bus");
    let report = restore_state_into_bus(&store, &bus).expect("restore");
    assert_eq!(report.flows, vec![spec]);
}

#[tokio::test(flavor = "multi_thread")]
async fn adapter_persists_flows_only_after_confirmed_flow_responses() {
    let dir = TempDir::new("adapter");
    let db = dir.db_path();
    let bus = EventBus::new("state-adapter-bus");

    for descriptor in flow_management_schemas() {
        bus.schemas().register(descriptor).expect("register schema");
    }

    let flow_path = path("/adapters/flow");
    let flow_thing = bus
        .paths()
        .register(flow_path.clone(), Vec::new(), Vec::new())
        .expect("mount flow path");

    let root = PrincipalId::root();
    for action in [BusAction::Emit, BusAction::Request, BusAction::Receive] {
        bus.grants()
            .add_grant(
                Grant::new(
                    root.clone(),
                    action,
                    any_glob(),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    root.clone(),
                )
                .with_follow_new(true),
            )
            .expect("root grant");
    }
    let flow_principal = principal("/adapters/flow");
    bus.grants().register_principal(
        flow_principal.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );
    bus.grants()
        .add_grant(
            Grant::new(
                flow_principal.clone(),
                BusAction::Emit,
                any_glob(),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root.clone(),
            )
            .with_follow_new(true),
        )
        .expect("flow emit grant");

    let supervisor = Supervisor::new(bus.clone());
    let adapter: Arc<StateAdapter> = Arc::new(
        StateAdapter::new(StateConfig::new().with_storage(StateStorage::SqliteFile(db)))
            .expect("build adapter"),
    );
    let _handle = supervisor
        .start_root_adapter(adapter.clone())
        .expect("start state adapter");
    adapter.wait_ready().await.expect("ready");

    let spec = sample_flow("flow-observed");

    // A stand-in Flow adapter: an **active handler** route that answers each request with the
    // canned payload the test wants. A `Request` may only travel through `bus.request()`, which
    // routes it to a handler and registers a waiter — `emit()` refuses one outright (H-1a), so
    // the request has to go through the real path here.
    bus.grants()
        .add_grant(
            Grant::new(
                flow_principal.clone(),
                BusAction::Receive,
                any_glob(),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root.clone(),
            )
            .with_follow_new(true),
        )
        .expect("flow receive grant");
    let canned: Arc<std::sync::Mutex<std::collections::VecDeque<(SchemaName, serde_json::Value)>>> =
        Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(vec![
            (
                flow_upsert_response_schema_name(),
                json!({ "ok": false, "id": spec.id, "replaced": false, "active_flows": 0 }),
            ),
            (
                flow_upsert_response_schema_name(),
                json!({ "ok": true, "id": spec.id, "replaced": false, "active_flows": 1 }),
            ),
            (
                flow_remove_response_schema_name(),
                json!({ "ok": true, "id": spec.id, "removed": true, "active_flows": 0 }),
            ),
        ])));
    let handler_sub = bus.subscribe(Route::new(
        flow_principal.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(any_glob(), SchemaPattern::Any),
        DeliveryClass::Latest { capacity: 32 },
    ));
    let responder_bus = Arc::clone(&bus);
    let responder_principal = flow_principal.clone();
    let responder_canned = Arc::clone(&canned);
    tokio::spawn(async move {
        while let Some(delivery) = handler_sub.recv().await {
            // Only requests are answered: this route also sees the responses it emits.
            if !matches!(delivery.event.kind, EventKind::Request { .. }) {
                continue;
            }
            let Some((schema, payload)) = responder_canned
                .lock()
                .expect("canned lock")
                .pop_front()
            else {
                continue;
            };
            let _ = responder_bus.emit(Event::response_to(
                &delivery.event,
                schema,
                payload,
                responder_principal.clone(),
                Origin::Adapter,
            ));
        }
    });

    // 1. A rejected upsert response must persist nothing.
    bus.request(Event::request(
        flow_thing,
        flow_path.clone(),
        flow_upsert_request_schema_name(),
        json!(FlowUpsertRequest { spec: spec.clone() }),
        5_000,
        root.clone(),
        Origin::Human,
    ))
    .await
    .expect("the rejected upsert request is answered");

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(adapter
        .store()
        .get_flow("flow-observed")
        .expect("read store")
        .is_none());

    // 2. A confirmed upsert response persists the Flow.
    bus.request(Event::request(
        flow_thing,
        flow_path.clone(),
        flow_upsert_request_schema_name(),
        json!(FlowUpsertRequest { spec: spec.clone() }),
        5_000,
        root.clone(),
        Origin::Human,
    ))
    .await
    .expect("the accepted upsert request is answered");
    wait_until(|| {
        adapter
            .store()
            .get_flow("flow-observed")
            .expect("read store")
            .is_some()
    })
    .await;

    // 3. A confirmed remove response deletes it again.
    bus.request(Event::request(
        flow_thing,
        flow_path,
        flow_remove_request_schema_name(),
        json!(FlowRemoveRequest {
            id: spec.id.clone()
        }),
        5_000,
        root,
        Origin::Human,
    ))
    .await
    .expect("the remove request is answered");
    wait_until(|| {
        adapter
            .store()
            .get_flow("flow-observed")
            .expect("read store")
            .is_none()
    })
    .await;
}

#[test]
fn scenes_are_kept_in_the_order_first_stored_and_restored_for_the_routine_engine() {
    let dir = std::env::temp_dir().join(format!("wrath-state-scenes-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let db = dir.join("state.db");
    let scene = |id: &str, name: &str| -> wrath_adapter_flow::SceneSpec {
        serde_json::from_value(json!({
            "id": id,
            "name": name,
            "entries": [{ "target_path": "/home/hall/light", "schema": "switch@1", "payload": { "on": true } }]
        }))
        .expect("scene")
    };
    {
        let store = StateStore::open(&StateStorage::SqliteFile(db.clone())).expect("open store");
        store.upsert_scene(&scene("evening", "Evening")).unwrap();
        store.upsert_scene(&scene("morning", "Morning")).unwrap();
        store.upsert_scene(&scene("away", "Away")).unwrap();
        // A rename keeps its place; a removal forgets it.
        store.upsert_scene(&scene("evening", "Evening glow")).unwrap();
        assert!(store.remove_scene("morning").unwrap());
        assert!(!store.remove_scene("morning").unwrap());
    }
    let store = StateStore::open(&StateStorage::SqliteFile(db)).expect("reopen store");
    let bus = EventBus::new("bus-scenes-restore");
    let report = wrath_adapter_state::restore_state_into_bus(&store, &bus).expect("restore");
    let names: Vec<&str> = report.scenes.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["Evening glow", "Away"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The assistant is told it can set numbers, choose options, count and run timers that live in
/// the hub, and a scene it activates puts them back as the assistant: its role allows those
/// changes, and each one draws on the same budget as every other change it makes.
#[test]
fn an_assistant_may_change_what_lives_in_the_hub_within_its_one_budget() {
    let bus = EventBus::new("assistant-helpers-bus");
    let assistant = principal("/principals/assistant");
    install_role_grants(&bus, &assistant, PrincipalRole::Agent);
    let grants = PrincipalRole::Agent.default_grants(&assistant);
    let budget_of = |name: &SchemaName| {
        grants
            .iter()
            .filter(|grant| grant.action == BusAction::Request && grant.effect == GrantEffect::Allow)
            .find(|grant| grant.schema.matches(name))
            .and_then(|grant| grant.constraints.max_rate)
    };
    let switch_budget = budget_of(&schema("switch@1")).expect("a switch change is counted");
    for name in [
        "helper.number.request@1",
        "helper.select.request@1",
        "helper.counter.request@1",
        "helper.timer.request@1",
        // What a scene sends to put a number, a choice or a counter back.
        "helper.number@1",
        "helper.select@1",
        "helper.counter@1",
    ] {
        let name = schema(name);
        assert!(
            matches!(
                evaluate(&bus, &assistant, BusAction::Request, &name, SafetyClass::Standard, None),
                GrantDecision::Allow { .. }
            ),
            "{name} is allowed for the assistant"
        );
        assert_eq!(budget_of(&name), Some(switch_budget), "{name} shares the one budget");
    }
}

#[test]
fn assistants_read_integration_status_but_not_system_or_bus_details() {
    let bus = EventBus::new("system-read");
    let agent = principal("/principals/assistant");
    install_role_grants(&bus,&agent,PrincipalRole::Agent);
    let receives = |at:&str, name:&str| {
        matches!(bus.grants().evaluate(&GrantCheck {
            principal:&agent, subscriber_class:SubscriberClass::Agent, action:BusAction::Receive,
            thing_id:ThingId::mint(),path:&path(at),schema:&schema(name),
            schema_ephemeral:false,schema_safety:SafetyClass::Standard,thing_mounted_at:None,
            provenance:Provenance::from_origin(Origin::Adapter),hop_count:1,now:Utc::now(),
        }), GrantDecision::Allow {..})
    };
    assert!(receives("/system/integrations/hue","integration.status@1"));
    assert!(!receives("/system/integrations/hue","integration.status@2"));
    assert!(!receives("/system/integrations/hue","state@1"));
    assert!(!receives("/system/other","integration.status@1"));
    assert!(!receives("/system/bus","grant.ask@1"));
    assert!(!receives("/system","state@1"));
}
