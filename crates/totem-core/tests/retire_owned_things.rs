//! Retiring what a stopped owner exposed, and an owner unmounting its own mounts.
//!
//! - `KernelPathState::unmount_owned_by` (pure): every mount of every Thing owned by a
//!   principal or its children goes, nothing else does, and identities are never reused.
//! - `KernelInput::UnmountOwnedBy` drops the retained state of those Things.
//! - `Supervisor::retire_owned_things` refuses while the owner runs, then unmounts and evicts.
//! - `AdapterContext::unmount_owned` only touches the adapter's own mounts.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use tokio::sync::{mpsc, watch};
use totem_core::kernel::{
    principal_is_or_descends_from, step, KernelInput, KernelPathState, KernelState,
};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, AdapterStatus, BusAction, CoreError, Event, EventBus,
    Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, Schema,
    SchemaName, SchemaPattern, SubscriberClass, Supervisor, ThingId,
};
use uuid::Uuid;

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).single().unwrap()
}

fn id(n: u128) -> ThingId {
    ThingId {
        id: Uuid::from_u128(n),
        generation: 0,
    }
}

#[test]
fn descent_is_by_whole_segments_only() {
    let parent = principal("/adapters/wled");
    assert!(principal_is_or_descends_from(&parent, &parent));
    assert!(principal_is_or_descends_from(
        &principal("/adapters/wled/porch"),
        &parent
    ));
    assert!(principal_is_or_descends_from(
        &principal("/adapters/wled/porch/strip"),
        &parent
    ));
    assert!(!principal_is_or_descends_from(
        &principal("/adapters/wled2"),
        &parent
    ));
    assert!(!principal_is_or_descends_from(
        &principal("/adapters"),
        &parent
    ));
}

#[test]
fn unmount_owned_by_takes_every_mount_of_the_owner_and_its_children_only() {
    let mut state = KernelPathState::new();
    let owner = principal("/adapters/wled");
    let child = principal("/adapters/wled/porch");
    let sibling = principal("/adapters/wled2");
    state
        .register(
            p("/wled/kitchen"),
            vec![],
            vec![],
            Some(owner.clone()),
            id(1),
            t0(),
        )
        .unwrap();
    state
        .mount_alias(id(1), p("/home/kitchen/strip"), t0())
        .unwrap();
    state
        .register(p("/wled/porch"), vec![], vec![], Some(child), id(2), t0())
        .unwrap();
    state
        .register(p("/wled2/hall"), vec![], vec![], Some(sibling), id(3), t0())
        .unwrap();
    state
        .register(p("/home/note"), vec![], vec![], None, id(4), t0())
        .unwrap();

    let gone = state.unmount_owned_by(&owner);
    assert_eq!(
        gone,
        vec![
            (id(1), vec![p("/home/kitchen/strip"), p("/wled/kitchen")]),
            (id(2), vec![p("/wled/porch")]),
        ]
    );
    for path in ["/wled/kitchen", "/home/kitchen/strip", "/wled/porch"] {
        assert_eq!(state.resolve(&p(path)), None, "{path} must be unmounted");
    }
    assert_eq!(state.resolve(&p("/wled2/hall")), Some(id(3)));
    assert_eq!(state.resolve(&p("/home/note")), Some(id(4)));

    // Identity is not the path: the records stay, and nothing is returned a second time.
    assert!(state.get(id(1)).is_some());
    assert!(!state.has_mounts(id(1)));
    assert!(state.unmount_owned_by(&owner).is_empty());

    // The same path can be mounted again, but only with a fresh identity.
    assert!(state
        .register(
            p("/wled/kitchen"),
            vec![],
            vec![],
            Some(owner.clone()),
            id(1),
            t0()
        )
        .is_err());
    state
        .register(p("/wled/kitchen"), vec![], vec![], Some(owner), id(5), t0())
        .unwrap();
    assert_eq!(state.resolve(&p("/wled/kitchen")), Some(id(5)));
}

#[test]
fn unmount_owned_path_refuses_someone_elses_mount() {
    let mut state = KernelPathState::new();
    let owner = principal("/adapters/a");
    state
        .register(
            p("/a/one"),
            vec![],
            vec![],
            Some(owner.clone()),
            id(1),
            t0(),
        )
        .unwrap();
    state.mount_alias(id(1), p("/a/alias"), t0()).unwrap();
    state
        .register(
            p("/a/foreign"),
            vec![],
            vec![],
            Some(principal("/adapters/b")),
            id(2),
            t0(),
        )
        .unwrap();
    state
        .register(p("/a/unowned"), vec![], vec![], None, id(3), t0())
        .unwrap();

    assert!(matches!(
        state.unmount_owned_path(&p("/a/foreign"), &owner),
        Err(CoreError::Denied(_))
    ));
    assert!(matches!(
        state.unmount_owned_path(&p("/a/unowned"), &owner),
        Err(CoreError::Denied(_))
    ));
    assert!(matches!(
        state.unmount_owned_path(&p("/a/missing"), &owner),
        Err(CoreError::PathNotFound(_))
    ));
    assert_eq!(
        state.unmount_owned_path(&p("/a/alias"), &owner).unwrap(),
        (id(1), false)
    );
    assert_eq!(
        state.unmount_owned_path(&p("/a/one"), &owner).unwrap(),
        (id(1), true)
    );
    assert_eq!(state.resolve(&p("/a/foreign")), Some(id(2)));
}

#[test]
fn the_pure_step_unmounts_every_thing_of_a_retired_owner() {
    let mut state = KernelState::new("retire-bus", 7, t0());
    let owner = principal("/adapters/sensor-feed");
    step(
        &mut state,
        KernelInput::MountThing {
            path: p("/feed/one"),
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            owner: Some(owner.clone()),
        },
        t0(),
    )
    .unwrap();
    step(&mut state, KernelInput::UnmountOwnedBy { owner }, t0()).unwrap();
    assert_eq!(state.paths().resolve(&p("/feed/one")), None);
}

/// Registers one Thing under its prefix, emits a retained reading, then serves unmount
/// requests sent over a channel and reports each result back.
struct Exposer {
    manifest: AdapterManifest,
    thing_path: Path,
    schema: SchemaName,
    requests: tokio::sync::Mutex<Option<mpsc::Receiver<Path>>>,
    results: mpsc::Sender<Result<ThingId, String>>,
    mounted: mpsc::Sender<ThingId>,
}

#[async_trait]
impl Adapter for Exposer {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let thing =
            ctx.register_thing(self.thing_path.clone(), vec![self.schema.clone()], vec![])?;
        ctx.emit(Event::fact(
            thing,
            self.thing_path.clone(),
            self.schema.clone(),
            json!({"value": 1}),
            ctx.principal().clone(),
            Origin::Adapter,
        ))?;
        let _ = self.mounted.send(thing).await;
        let mut requests = self.requests.lock().await.take();
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                Some(path) = async {
                    match requests.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let _ = self.results.send(ctx.unmount_owned(&path).map_err(|e| e.to_string())).await;
                }
            }
        }
    }
}

struct Started {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    owner: PrincipalId,
    thing: ThingId,
    schema: SchemaName,
    unmount: mpsc::Sender<Path>,
    results: mpsc::Receiver<Result<ThingId, String>>,
}

async fn start_exposer(bus_id: &str) -> Started {
    let bus = EventBus::new(bus_id);
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let schema = SchemaName::parse("reading@1").unwrap();
    bus.schemas()
        .register(Schema::new(schema.clone(), json!({})).with_retained(true))
        .unwrap();
    let owner = principal("/adapters/exposer");
    let (unmount, requests) = mpsc::channel(4);
    let (results_tx, results) = mpsc::channel(4);
    let (mounted_tx, mut mounted) = mpsc::channel(1);
    let adapter = Arc::new(Exposer {
        manifest: AdapterManifest {
            name: "exposer".to_string(),
            version: "0.1.0".to_string(),
            principal: owner.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/exposer"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema.clone()],
            schemas_accepted: vec![],
            bus_grants: vec![Grant::new(
                owner.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(PathGlob::new("/exposer/**").unwrap()),
                SchemaPattern::Exact(schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )],
            sandbox: vec![],
        },
        thing_path: p("/exposer/one"),
        schema: schema.clone(),
        requests: tokio::sync::Mutex::new(Some(requests)),
        results: results_tx,
        mounted: mounted_tx,
    });
    supervisor.start_root_adapter(adapter).unwrap();
    let thing = tokio::time::timeout(Duration::from_secs(5), mounted.recv())
        .await
        .expect("the adapter mounts its Thing")
        .expect("mounted");
    assert!(
        bus.retained_event(thing, &schema).is_some(),
        "the reading is retained"
    );
    Started {
        bus,
        supervisor,
        owner,
        thing,
        schema,
        unmount,
        results,
    }
}

#[tokio::test]
async fn retiring_a_stopped_owner_unmounts_its_things_and_drops_their_state() {
    let started = start_exposer("retire-live").await;
    let refused = started.supervisor.retire_owned_things(&started.owner);
    assert!(
        matches!(refused, Err(CoreError::Denied(_))),
        "never while it runs"
    );
    assert!(started.bus.paths().resolve(&p("/exposer/one")).is_some());

    assert!(started.supervisor.stop_adapter(&started.owner));
    assert!(!matches!(
        started.supervisor.status(&started.owner),
        Some(AdapterStatus::Running)
    ));
    let retired = started
        .supervisor
        .retire_owned_things(&started.owner)
        .unwrap();
    assert_eq!(retired, vec![started.thing]);
    assert_eq!(started.bus.paths().resolve(&p("/exposer/one")), None);
    assert!(started
        .bus
        .retained_event(started.thing, &started.schema)
        .is_none());
    assert!(started
        .supervisor
        .retire_owned_things(&started.owner)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn an_adapter_unmounts_only_its_own_mounts() {
    let mut started = start_exposer("unmount-own").await;
    started
        .bus
        .paths()
        .register(p("/exposer/planted"), vec![], vec![])
        .unwrap();
    started
        .bus
        .paths()
        .register(p("/elsewhere/x"), vec![], vec![])
        .unwrap();

    for (path, ok) in [
        ("/elsewhere/x", false),
        ("/exposer/planted", false),
        ("/exposer/one", true),
    ] {
        started.unmount.send(p(path)).await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), started.results.recv())
            .await
            .expect("answered")
            .expect("open");
        assert_eq!(result.is_ok(), ok, "{path}: {result:?}");
    }
    assert!(started.bus.paths().resolve(&p("/elsewhere/x")).is_some());
    assert!(started
        .bus
        .paths()
        .resolve(&p("/exposer/planted"))
        .is_some());
    assert_eq!(started.bus.paths().resolve(&p("/exposer/one")), None);
    assert!(started
        .bus
        .retained_event(started.thing, &started.schema)
        .is_none());
    started.supervisor.stop_adapter(&started.owner);
}
