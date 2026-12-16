//! Concurrent stress, correctness-under-contention, throughput and allocation
//! benchmarks for `wrath-core`'s threading / async concurrency model.
//!
//! What this suite pins down:
//! - **Zero deadlocks** under 32 concurrent emitting adapters + 64 concurrent
//!   subscribers/readers + concurrent renames and hardware replacement.
//! - **Zero lost, duplicated or reordered retained+live events** (BUG-1..BUG-3
//!   regressions stay closed under real thread contention, not just in the model).
//! - **Throughput (events/sec)** under concurrent emitters so contention regressions are
//!   visible in test output. Heap allocations per event are measured in `perf_report.rs`,
//!   which owns a counting global allocator and therefore runs as its own test binary.
//!
//! Every wait is bounded: no test in this file can hang the suite.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use wrath_core::{
    BusAction, DeliveryClass, Event, EventBus, EventId, Grant, GrantEffect, GrantTarget, Origin,
    Path, PathGlob, PathTree, PrincipalId, PrincipalKind, Route, RouteFilter, Schema, SchemaName,
    SchemaPattern, SubscriberClass, Subscription, ThingId,
};

// ---------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------

const EMITTERS: usize = 32;
const SUBSCRIBERS: usize = 64;
const EVENTS_PER_EMITTER: u64 = 128;
/// Hard upper bound on any single phase of these tests; exceeding it fails the
/// test instead of hanging the suite.
const PHASE_DEADLINE: Duration = Duration::from_secs(120);

fn path(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

/// Registers a principal plus a broad `follow_new` grant for `actions`.
///
/// `follow_new = true` on a non-pinned target keeps `SafetyClass::Standard`
/// schemas on newly mounted Things allowed, so these tests measure the
/// concurrency model rather than the newly-mounted-Thing downgrade policy.
fn allow(bus: &EventBus, who: &PrincipalId, actions: &[BusAction]) {
    bus.grants()
        .register_principal(who.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    for action in actions {
        let grant = Grant::new(
            who.clone(),
            *action,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        )
        .with_follow_new(true);
        bus.grants().add_grant(grant).unwrap();
    }
}

fn fact(thing: ThingId, at: &Path, schema: &SchemaName, emitter: &PrincipalId, n: u64) -> Event {
    Event::fact(
        thing,
        at.clone(),
        schema.clone(),
        json!({ "n": n, "pad": "0123456789abcdef" }),
        emitter.clone(),
        Origin::Adapter,
    )
}

/// Bounded join: panics (fails the test) instead of hanging forever.
fn join_bounded<T: Send + 'static>(handles: Vec<std::thread::JoinHandle<T>>, what: &str) -> Vec<T> {
    let deadline = Instant::now() + PHASE_DEADLINE;
    loop {
        if handles.iter().all(|h| h.is_finished()) {
            break;
        }
        if Instant::now() > deadline {
            panic!("{what}: threads did not finish within {PHASE_DEADLINE:?} (possible deadlock)");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    handles
        .into_iter()
        .map(|h| h.join().expect("worker thread panicked"))
        .collect()
}

/// Drains `sub` on the current thread until `stop` is set and the queue is empty.
/// Returns the received `(EventId, emitter, sequence)` triples.
fn drain_subscription(
    sub: &Subscription,
    stop: &AtomicBool,
    expected: usize,
) -> Vec<(EventId, PrincipalId, u64)> {
    let mut received = Vec::with_capacity(expected);
    loop {
        let mut progressed = false;
        while let Some(delivery) = sub.try_recv() {
            progressed = true;
            let seq = delivery.event.payload["n"].as_u64().unwrap_or_default();
            received.push((delivery.event.id, delivery.event.emitter.clone(), seq));
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
        }
        if stop.load(Ordering::Relaxed) && !progressed {
            break;
        }
        if !progressed {
            std::thread::yield_now();
        }
    }
    received
}

fn assert_no_duplicates_and_per_emitter_order(
    received: &[(EventId, PrincipalId, u64)],
    what: &str,
) {
    let mut ids: HashSet<EventId> = HashSet::with_capacity(received.len());
    let mut last_seq: HashMap<&PrincipalId, u64> = HashMap::new();
    for (id, emitter, seq) in received {
        assert!(ids.insert(*id), "{what}: duplicate delivery of event {id}");
        if let Some(prev) = last_seq.get(emitter) {
            assert!(
                *seq > *prev,
                "{what}: out-of-order delivery for {emitter}: {prev} then {seq}"
            );
        }
        last_seq.insert(emitter, *seq);
    }
}

// ---------------------------------------------------------------------------
// 1. 32 concurrent emitters x 64 concurrent subscribers: no deadlock, no loss,
//    no duplicates, per-emitter order preserved.
// ---------------------------------------------------------------------------

#[test]
fn concurrent_32_emitters_64_subscribers_no_deadlock_no_loss_no_duplicates() {
    let bus = EventBus::new("perf-bus");
    let retained_schema = schema_name("reading@1");
    let live_schema = schema_name("tick@1");
    bus.schemas()
        .register(Schema::new(retained_schema.clone(), json!({})).with_retained(true))
        .unwrap();
    bus.schemas()
        .register(Schema::new(live_schema.clone(), json!({})))
        .unwrap();

    let emitters: Vec<PrincipalId> = (0..EMITTERS)
        .map(|i| principal(&format!("/adapters/emit-{i}")))
        .collect();
    let subscribers: Vec<PrincipalId> = (0..SUBSCRIBERS)
        .map(|i| principal(&format!("/adapters/sub-{i}")))
        .collect();
    for emitter in &emitters {
        allow(
            &bus,
            emitter,
            &[
                BusAction::Emit,
                BusAction::Mount,
                BusAction::Receive,
                BusAction::Request,
            ],
        );
    }
    for subscriber in &subscribers {
        allow(&bus, subscriber, &[BusAction::Receive]);
    }

    let things: Vec<(ThingId, Path)> = (0..EMITTERS)
        .map(|i| {
            let p = path(&format!("/zones/z{i}/slot-0"));
            let id = bus.paths().register(p.clone(), vec![], vec![]).unwrap();
            (id, p)
        })
        .collect();

    let total_events = EMITTERS as u64 * EVENTS_PER_EMITTER;
    let pre_events = 8u64;
    let stop = Arc::new(AtomicBool::new(false));

    // Mixed route shapes: retained + live replay, glob + exact path targets,
    // reliable + latest delivery, tiny (drop-oldest) + large capacities.
    let mut subscriber_handles = Vec::new();
    let mut expected_reliable = 0u64;
    for (idx, subscriber) in subscribers.iter().enumerate() {
        let delivery = match idx % 4 {
            0 => {
                expected_reliable += 1;
                DeliveryClass::Reliable {
                    capacity: (total_events + pre_events) as usize + 16,
                }
            }
            1 => DeliveryClass::Latest { capacity: 8 },
            2 => DeliveryClass::Latest {
                capacity: (total_events + pre_events) as usize + 16,
            },
            _ => DeliveryClass::Latest { capacity: 64 },
        };
        let include_retained = idx % 2 == 0;
        let target = if idx % 8 == 7 {
            GrantTarget::ExactPath(things[idx % things.len()].1.clone())
        } else {
            GrantTarget::PathGlob(PathGlob::any())
        };
        let filter = RouteFilter::new(target, SchemaPattern::Any).with_retained(include_retained);
        let route = Route::observer(subscriber.clone(), SubscriberClass::Standard, filter, delivery);
        let sub = bus.subscribe(route);
        let stop = Arc::clone(&stop);
        let is_reliable = idx % 4 == 0;
        subscriber_handles.push(std::thread::spawn(move || {
            let received = drain_subscription(&sub, &stop, total_events as usize);
            (is_reliable, received)
        }));
    }

    // Seed retained state so retained-replay subscribers have something to replay
    // while the emitters race.
    for (idx, (thing, at)) in things.iter().enumerate().take(pre_events as usize) {
        bus.emit(fact(
            *thing,
            at,
            &retained_schema,
            &emitters[idx % EMITTERS],
            0,
        ))
        .unwrap();
    }

    let mut emitter_handles = Vec::new();
    for (idx, emitter) in emitters.iter().enumerate() {
        let bus = Arc::clone(&bus);
        let emitter = emitter.clone();
        let (thing, at) = things[idx].clone();
        let retained_schema = retained_schema.clone();
        let live_schema = live_schema.clone();
        emitter_handles.push(std::thread::spawn(move || {
            for n in 1..=EVENTS_PER_EMITTER {
                let schema = if n % 2 == 0 {
                    &retained_schema
                } else {
                    &live_schema
                };
                bus.emit(fact(thing, &at, schema, &emitter, n)).unwrap();
            }
        }));
    }

    join_bounded(emitter_handles, "emitters");
    std::thread::sleep(Duration::from_millis(250));
    stop.store(true, Ordering::Relaxed);
    let results = join_bounded(subscriber_handles, "subscribers");

    let mut reliable_seen = 0u64;
    for (is_reliable, received) in &results {
        let what = format!("subscriber (reliable={is_reliable})");
        assert_no_duplicates_and_per_emitter_order(received, &what);
        if *is_reliable {
            reliable_seen += 1;
            assert_eq!(
                received.len() as u64,
                total_events + pre_events,
                "{what}: lost events under concurrency ({} of {})",
                received.len(),
                total_events + pre_events
            );
        }
    }
    assert_eq!(reliable_seen, (SUBSCRIBERS / 4) as u64);
    assert!(expected_reliable > 0);
}

// ---------------------------------------------------------------------------
// 2. Retained replay vs live delivery under a concurrent subscribe: exactly
//    once, in emit order (BUG-3 regression guard).
// ---------------------------------------------------------------------------

#[test]
fn retained_replay_and_live_delivery_are_exactly_once_and_ordered_under_concurrent_subscribe() {
    let bus = EventBus::new("retained-race-bus");
    let retained_schema = schema_name("reading@1");
    bus.schemas()
        .register(Schema::new(retained_schema.clone(), json!({})).with_retained(true))
        .unwrap();

    let emitter = principal("/adapters/emitter");
    let subscriber = principal("/adapters/subscriber");
    allow(&bus, &emitter, &[BusAction::Emit]);
    allow(&bus, &subscriber, &[BusAction::Receive]);

    let thing_path = path("/zones/alpha/one");
    let thing = bus.paths().register(thing_path.clone(), vec![], vec![]).unwrap();

    const TOTAL: u64 = 400;
    // Seed the replay so even a subscriber scheduled before the emitter has a fact to read.
    bus.emit(fact(thing, &thing_path, &retained_schema, &emitter, 1))
        .unwrap();
    let attach_bus = Arc::clone(&bus);
    let subscriber_for_thread = subscriber.clone();

    // Attach repeatedly while a single emitter thread streams retained facts.
    let attach = std::thread::spawn(move || {
        let mut attached = Vec::new();
        for _ in 0..60 {
            let route = Route::observer(
                subscriber_for_thread.clone(),
                SubscriberClass::Standard,
                RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
                    .with_retained(true),
                DeliveryClass::Reliable { capacity: 4096 },
            );
            let sub = attach_bus.subscribe(route);
            let mut seen = Vec::new();
            while let Some(delivery) = sub.try_recv() {
                seen.push(delivery.event.payload["n"].as_u64().unwrap_or_default());
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
            }
            attached.push(seen);
            std::thread::yield_now();
        }
        attached
    });

    let emit_bus = Arc::clone(&bus);
    let emitter_thread = std::thread::spawn(move || {
        for n in 2..=TOTAL {
            emit_bus
                .emit(fact(thing, &thing_path, &retained_schema, &emitter, n))
                .unwrap();
        }
    });

    join_bounded(vec![emitter_thread], "retained emitter");
    let attached = attach.join().expect("attach thread panicked");

    for (idx, seen) in attached.iter().enumerate() {
        let (Some(first), Some(last)) = (seen.first(), seen.last()) else {
            panic!("subscriber #{idx} missed retained replay");
        };
        let unique: HashSet<u64> = seen.iter().copied().collect();
        assert_eq!(
            unique.len(),
            seen.len(),
            "subscriber #{idx} received duplicate events (retained + live): {seen:?}"
        );
        for pair in seen.windows(2) {
            assert!(
                pair[0] < pair[1],
                "subscriber #{idx} received events out of order: {seen:?}"
            );
        }
        assert_eq!(
            seen.len() as u64,
            last - first + 1,
            "subscriber #{idx} lost events between {first} and {last}: {seen:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Concurrent renames + hardware replacement never deadlock and never leak
//    stale retained state from replaced hardware (BUG-1 / BUG-2 guards).
// ---------------------------------------------------------------------------

#[test]
fn concurrent_rename_and_replace_hardware_never_deadlock_or_leak_stale_retained() {
    let bus = EventBus::new("churn-bus");
    let retained_schema = schema_name("reading@1");
    bus.schemas()
        .register(Schema::new(retained_schema.clone(), json!({})).with_retained(true))
        .unwrap();

    let emitter = principal("/adapters/emitter");
    let subscriber = principal("/adapters/subscriber");
    allow(&bus, &emitter, &[BusAction::Emit, BusAction::Mount]);
    allow(&bus, &subscriber, &[BusAction::Receive]);

    const SLOTS: usize = 8;
    let mut slots = Vec::new();
    for slot in 0..SLOTS {
        let p = path(&format!("/zones/churn/slot-{slot}"));
        bus.paths().register(p.clone(), vec![], vec![]).unwrap();
        slots.push(p);
    }

    // Emitters keep writing retained state for whatever identity currently owns
    // their slot, following renames and hardware replacement.
    // Set once any emitter has emitted, so the readers attach while there is state to replay
    // (on a loaded machine they could otherwise finish before the first emission).
    let emitted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut handles = Vec::new();
    for slot in 0..SLOTS {
        let bus = Arc::clone(&bus);
        let emitter = emitter.clone();
        let schema = retained_schema.clone();
        let emitted = Arc::clone(&emitted);
        handles.push(std::thread::spawn(move || {
            let marker = format!("slot-{slot}");
            let moved_marker = format!("moved-{slot}-");
            for n in 0..150u64 {
                let candidate = bus.paths().list().into_iter().find(|rec| {
                    rec.primary_path.as_str().contains(&marker)
                        || rec.primary_path.as_str().contains(&moved_marker)
                });
                if let Some(rec) = candidate {
                    if bus
                        .emit(fact(
                            rec.thing_id,
                            &rec.primary_path,
                            &schema,
                            &emitter,
                            n,
                        ))
                        .is_ok()
                    {
                        emitted.store(true, std::sync::atomic::Ordering::Release);
                    }
                }
                std::thread::yield_now();
            }
        }));
    }

    // A churn thread renames and replaces hardware concurrently.
    let churn_bus = Arc::clone(&bus);
    let churn_slots = slots.clone();
    let churn = std::thread::spawn(move || {
        for round in 0..40u32 {
            for (slot, p) in churn_slots.iter().enumerate() {
                if slot % 2 == 0 {
                    let to = path(&format!("/zones/churn/moved-{slot}-{round}"));
                    let _ = churn_bus.paths().rename(p, to);
                } else {
                    let _ = churn_bus.paths().replace_hardware(p);
                }
            }
            std::thread::yield_now();
        }
    });

    // Readers attach repeatedly with retained replay while the tree churns.
    let reader_bus = Arc::clone(&bus);
    let reader_sub = subscriber.clone();
    let reader_emitted = Arc::clone(&emitted);
    let reader = std::thread::spawn(move || {
        let mut deliveries = 0usize;
        // Bounded: should no emission ever land, the assertion below says so instead of hanging.
        let give_up = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !reader_emitted.load(std::sync::atomic::Ordering::Acquire) && std::time::Instant::now() < give_up {
            std::thread::yield_now();
        }
        for _ in 0..40 {
            let route = Route::observer(
                reader_sub.clone(),
                SubscriberClass::Standard,
                RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
                    .with_retained(true),
                DeliveryClass::Latest { capacity: 256 },
            );
            let sub = reader_bus.subscribe(route);
            while sub.try_recv().is_some() {
                deliveries += 1;
            }
        }
        deliveries
    });

    join_bounded(handles, "churn emitters");
    churn.join().expect("churn thread panicked");
    let deliveries = reader.join().expect("reader thread panicked");
    assert!(deliveries > 0, "readers observed no deliveries at all");

    // Deterministic post-churn check: retained replay must never hand out state
    // belonging to a Thing that no longer has any live mount (BUG-1).
    let route = Route::observer(
        subscriber.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
            .with_retained(true),
        DeliveryClass::Latest { capacity: 4096 },
    );
    let sub = bus.subscribe(route);
    let mut leaked = Vec::new();
    while let Some(delivery) = sub.try_recv() {
        let ev = delivery.event;
        if bus.paths().paths_for(ev.thing_id).is_empty() {
            leaked.push((ev.thing_id, ev.path.to_string()));
        }
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
    }
    assert!(
        leaked.is_empty(),
        "retained state leaked for unmounted/replaced Things: {leaked:?}"
    );
}

// ---------------------------------------------------------------------------
// 6. Two threads emitting the SAME retained key: a subscriber's last delivered
//    value must equal the retained last value (per-key fan-out ordering).
// ---------------------------------------------------------------------------

#[test]
fn concurrent_emits_on_the_same_retained_key_keep_last_delivered_equal_to_retained() {
    let bus = EventBus::new("same-key-bus");
    let retained_schema = schema_name("reading@1");
    bus.schemas()
        .register(Schema::new(retained_schema.clone(), json!({})).with_retained(true))
        .unwrap();

    let emitter = principal("/adapters/emitter");
    let latest_sub = principal("/adapters/latest");
    let reliable_sub = principal("/adapters/reliable");
    allow(&bus, &emitter, &[BusAction::Emit]);
    allow(&bus, &latest_sub, &[BusAction::Receive]);
    allow(&bus, &reliable_sub, &[BusAction::Receive]);

    let thing_path = path("/zones/same/one");
    let thing = bus.paths().register(thing_path.clone(), vec![], vec![]).unwrap();

    // A `Latest { capacity: 1 }` route is the sharpest probe: it keeps exactly one event, so
    // an out-of-order fan-out leaves it holding a value older than the retained map.
    let latest = bus.subscribe(Route::observer(
        latest_sub,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Latest { capacity: 1 },
    ));
    // A wide fan-out makes the window between "retained map updated" and "event queued"
    // observable: without per-key serialization a second emitter can overtake the first
    // while it is still walking its routes, leaving the queue on an older value.
    let mut wide = Vec::new();
    for idx in 0..48 {
        let who = principal(&format!("/adapters/wide-{idx}"));
        allow(&bus, &who, &[BusAction::Receive]);
        wide.push(bus.subscribe(Route::observer(
            who,
            SubscriberClass::Standard,
            RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
                .with_retained(false),
            DeliveryClass::Latest { capacity: 1 },
        )));
    }
    let reliable = bus.subscribe(Route::observer(
        reliable_sub,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Reliable { capacity: 65_536 },
    ));

    const THREADS: usize = 8;
    const PER_THREAD: u64 = 400;
    let mut handles = Vec::new();
    for t in 0..THREADS {
        let bus = Arc::clone(&bus);
        let emitter = emitter.clone();
        let schema = retained_schema.clone();
        let at = thing_path.clone();
        handles.push(std::thread::spawn(move || {
            for n in 0..PER_THREAD {
                bus.emit(fact(thing, &at, &schema, &emitter, t as u64 * 1_000 + n))
                    .unwrap();
            }
        }));
    }
    join_bounded(handles, "same-key emitters");

    let retained_id = bus
        .retained_event(thing, &retained_schema)
        .expect("retained event present")
        .id;

    // Every tiny Latest queue must end on the retained last value.
    for (idx, sub) in std::iter::once(&latest).chain(wide.iter()).enumerate() {
        let mut last: Option<EventId> = None;
        while let Some(delivery) = sub.try_recv() {
            last = Some(delivery.event.id);
        }
        assert_eq!(
            last,
            Some(retained_id),
            "Latest subscriber #{idx} ended on a value older than the retained last value"
        );
    }

    // The reliable subscriber must see every event exactly once, and its final delivery
    // must be the retained last value too.
    let mut ids: HashSet<EventId> = HashSet::new();
    let mut last: Option<EventId> = None;
    let mut count = 0u64;
    while let Some(delivery) = reliable.try_recv() {
        assert!(ids.insert(delivery.event.id), "duplicate delivery");
        last = Some(delivery.event.id);
        count += 1;
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
    }
    assert_eq!(count, THREADS as u64 * PER_THREAD, "lost events");
    assert_eq!(
        last,
        Some(retained_id),
        "reliable subscriber ended on a value older than the retained last value"
    );
}

// ---------------------------------------------------------------------------
// 7. The PathTree reverse index must stay an exact inverse of the mount map
//    through every mutation, including error paths.
// ---------------------------------------------------------------------------

#[test]
fn path_tree_reverse_index_survives_a_path_taken_over_by_another_thing() {
    // A record keeps its `primary_path` after its last mount is removed, so
    // `replace_hardware` can be asked to rebind a path another Thing has since taken over.
    // Whatever the mount map ends up holding, the reverse index must stay an exact inverse
    // of it — `paths_for` / `has_mounts` must never report a mount that `resolve` disagrees
    // with. (The takeover itself is pre-existing `PathTree` behaviour reachable only through
    // the raw `unmount` API; this test pins the index, not the takeover.)
    let tree = PathTree::new();
    let a = path("/zones/takeover/a");
    let c = path("/zones/takeover/c");

    let thing_a = tree.register(a.clone(), vec![], vec![]).unwrap();
    tree.unmount(&a).unwrap();
    tree.mount_alias(thing_a, c.clone()).unwrap();
    let thing_b = tree.register(a.clone(), vec![], vec![]).unwrap();

    tree.replace_hardware(&c).unwrap();

    let mounts = tree.match_glob(&PathGlob::any());
    for (mount_path, id) in &mounts {
        assert!(
            tree.paths_for(*id).contains(mount_path),
            "reverse index is missing {mount_path} for {id}"
        );
    }
    // Every Thing the reverse index reports a mount for must own that path in the mount map.
    for (thing, paths) in [(thing_a, tree.paths_for(thing_a)), (thing_b, tree.paths_for(thing_b))] {
        for p in &paths {
            assert_eq!(
                tree.resolve(p),
                Some(thing),
                "reverse index reports {p} for {thing} but the mount map resolves it elsewhere"
            );
        }
        assert_eq!(tree.has_mounts(thing), !paths.is_empty());
    }
}

#[test]
fn path_tree_reverse_index_stays_consistent_through_random_mutations() {
    let tree = PathTree::new();
    // Small deterministic PRNG so the sequence is reproducible without a dependency.
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let slots = 6usize;
    let mut known_things: Vec<ThingId> = Vec::new();
    for _ in 0..600 {
        let slot = (next() % slots as u64) as usize;
        let p = path(&format!("/zones/rand/slot-{slot}"));
        match next() % 5 {
            0 => {
                if let Ok(id) = tree.register(p, vec![], vec![]) {
                    known_things.push(id);
                }
            }
            1 => {
                if !known_things.is_empty() {
                    let id = known_things[(next() % known_things.len() as u64) as usize];
                    let alias = path(&format!("/zones/rand/alias-{slot}-{}", next() % 4));
                    let _ = tree.mount_alias(id, alias);
                }
            }
            2 => {
                let to = path(&format!("/zones/rand/moved-{slot}-{}", next() % 4));
                let _ = tree.rename(&p, to);
            }
            3 => {
                let _ = tree.unmount(&p);
            }
            _ => {
                let _ = tree.replace_hardware(&p);
            }
        }

        // Ground truth: the ordered mount list, which is what `paths_for` used to scan.
        let mounts = tree.match_glob(&PathGlob::any());
        let mut expected: HashMap<ThingId, Vec<Path>> = HashMap::new();
        for (mount_path, id) in mounts {
            expected.entry(id).or_default().push(mount_path);
        }
        for (id, paths) in &expected {
            let mut sorted = paths.clone();
            sorted.sort();
            assert_eq!(
                &tree.paths_for(*id),
                &sorted,
                "reverse index diverged from the mount map for {id}"
            );
            assert!(tree.has_mounts(*id));
        }
        for id in &known_things {
            if !expected.contains_key(id) {
                assert!(
                    tree.paths_for(*id).is_empty(),
                    "reverse index reports mounts for unmounted {id}"
                );
                assert!(!tree.has_mounts(*id));
            }
        }
    }
}


#[test]
fn concurrent_throughput_report() {
    let bus = EventBus::new("concurrent-bench-bus");
    let live_schema = schema_name("tick@1");
    bus.schemas()
        .register(Schema::new(live_schema.clone(), json!({})))
        .unwrap();

    let emitters: Vec<PrincipalId> = (0..EMITTERS)
        .map(|i| principal(&format!("/adapters/cemit-{i}")))
        .collect();
    for emitter in &emitters {
        allow(&bus, emitter, &[BusAction::Emit]);
    }
    let things: Vec<(ThingId, Path)> = (0..EMITTERS)
        .map(|i| {
            let p = path(&format!("/zones/cz{i}/slot-0"));
            let id = bus.paths().register(p.clone(), vec![], vec![]).unwrap();
            (id, p)
        })
        .collect();

    const N: u64 = 500;
    let total = EMITTERS as u64 * N;

    let mut subs = Vec::new();
    for idx in 0..8 {
        let subscriber = principal(&format!("/adapters/csub-{idx}"));
        allow(&bus, &subscriber, &[BusAction::Receive]);
        let route = Route::observer(
            subscriber,
            SubscriberClass::Standard,
            RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
                .with_retained(false),
            DeliveryClass::Latest {
                capacity: total as usize + 16,
            },
        );
        subs.push(bus.subscribe(route));
    }

    let start = Instant::now();
    let mut handles = Vec::new();
    for (idx, emitter) in emitters.iter().enumerate() {
        let bus = Arc::clone(&bus);
        let emitter = emitter.clone();
        let (thing, at) = things[idx].clone();
        let schema = live_schema.clone();
        handles.push(std::thread::spawn(move || {
            for n in 0..N {
                bus.emit(fact(thing, &at, &schema, &emitter, n)).unwrap();
            }
        }));
    }
    join_bounded(handles, "concurrent throughput emitters");
    let elapsed = start.elapsed();

    println!(
        "perf: concurrent emitters={EMITTERS} subscribers=8 events={total} throughput={:>12.0} ev/s",
        total as f64 / elapsed.as_secs_f64()
    );

    for (idx, sub) in subs.iter().enumerate() {
        let mut ids: HashSet<EventId> = HashSet::new();
        let mut count = 0u64;
        while let Some(delivery) = sub.try_recv() {
            assert!(
                ids.insert(delivery.event.id),
                "subscriber #{idx}: duplicate delivery of {}",
                delivery.event.id
            );
            count += 1;
        }
        assert_eq!(
            count, total,
            "subscriber #{idx} lost events under concurrency"
        );
    }
}
