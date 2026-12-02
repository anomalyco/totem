//! Throughput and heap-allocation report for `totem-core`'s emit + fan-out hot path.
//!
//! This file owns a counting `#[global_allocator]`, so it deliberately lives in its own
//! test binary: a counting allocator sees every thread in the process, and running it
//! alongside other tests would attribute their allocations to the measurement.
//!
//! The numbers printed here are the regression signal for hot-path allocation work:
//! allocations per emitted event must stay O(1) in the number of subscribers.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use serde_json::json;
use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, Grant, GrantEffect, GrantTarget, Origin, Path,
    PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter, Schema, SchemaName, SchemaPattern,
    SubscriberClass,
};

// ---------------------------------------------------------------------------
// Lightweight counting global allocator (zero dependencies).
// ---------------------------------------------------------------------------

struct CountingAllocator;

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static COUNTING_ENABLED: AtomicBool = AtomicBool::new(false);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING_ENABLED.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if COUNTING_ENABLED.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING_ENABLED.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: CountingAllocator = CountingAllocator;

/// Runs `f` with allocation counting enabled and returns `(allocations, bytes)`.
fn measure_allocations<F: FnOnce()>(f: F) -> (u64, u64) {
    let allocs_before = ALLOC_COUNT.load(Ordering::Relaxed);
    let bytes_before = ALLOC_BYTES.load(Ordering::Relaxed);
    COUNTING_ENABLED.store(true, Ordering::Relaxed);
    f();
    COUNTING_ENABLED.store(false, Ordering::Relaxed);
    (
        ALLOC_COUNT.load(Ordering::Relaxed) - allocs_before,
        ALLOC_BYTES.load(Ordering::Relaxed) - bytes_before,
    )
}

fn path(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

fn allow(bus: &EventBus, who: &PrincipalId, action: BusAction) {
    bus.grants()
        .register_principal(who.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    let grant = Grant::new(
        who.clone(),
        action,
        GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Any,
        GrantEffect::Allow,
        PrincipalId::root(),
    )
    .with_follow_new(true);
    bus.grants().add_grant(grant).unwrap();
}

#[test]
fn throughput_and_allocation_report() {
    for subscribers in [1usize, 8, 64] {
        let bus = EventBus::new("bench-bus");
        let retained_schema = schema_name("reading@1");
        bus.schemas()
            .register(Schema::new(retained_schema.clone(), json!({})).with_retained(true))
            .unwrap();

        let emitter = principal("/adapters/bench-emitter");
        allow(&bus, &emitter, BusAction::Emit);

        let thing_path = path("/zones/bench/one");
        let thing = bus.paths().register(thing_path.clone(), vec![], vec![]).unwrap();

        let mut subs = Vec::new();
        for idx in 0..subscribers {
            let subscriber = principal(&format!("/adapters/bench-sub-{idx}"));
            allow(&bus, &subscriber, BusAction::Receive);
            let route = Route::observer(
                subscriber,
                SubscriberClass::Standard,
                RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
                    .with_retained(false),
                DeliveryClass::Latest { capacity: 4096 },
            );
            subs.push(bus.subscribe(route));
        }

        const N: u64 = 2_000;
        let events: Vec<Event> = (0..N)
            .map(|n| {
                Event::fact(
                    thing,
                    thing_path.clone(),
                    retained_schema.clone(),
                    json!({ "n": n, "pad": "0123456789abcdef" }),
                    emitter.clone(),
                    Origin::Adapter,
                )
            })
            .collect();

        // Warm up (allocator, caches, first-touch pages).
        for ev in events.iter().take(64) {
            bus.emit(ev.clone()).unwrap();
        }
        for sub in &subs {
            while sub.try_recv().is_some() {}
        }

        let (allocs, bytes) = measure_allocations(|| {
            for ev in &events {
                bus.emit(ev.clone()).unwrap();
            }
        });
        let mut drained = 0usize;
        for sub in &subs {
            while let Some(delivery) = sub.try_recv() {
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
                drained += 1;
            }
        }

        let start = Instant::now();
        for ev in &events {
            bus.emit(ev.clone()).unwrap();
        }
        let elapsed = start.elapsed();
        for sub in &subs {
            while let Some(delivery) = sub.try_recv() {
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
            }
        }

        let per_sec = N as f64 / elapsed.as_secs_f64();
        let allocs_per_event = allocs as f64 / N as f64;
        let bytes_per_event = bytes as f64 / N as f64;
        println!(
            "perf: subscribers={subscribers:>3} events={N} throughput={per_sec:>12.0} ev/s \
             allocs/event={allocs_per_event:>8.2} bytes/event={bytes_per_event:>9.1} \
             deliveries={drained}"
        );

        assert!(per_sec > 0.0);
        // The fan-out must not allocate per subscriber: a per-subscriber event clone would
        // cost roughly 16 allocations per route per event, so this ceiling catches it while
        // leaving headroom for the fixed per-emit cost.
        let ceiling = 40.0 + 4.0 * subscribers as f64;
        assert!(
            allocs_per_event < ceiling,
            "allocation regression: {allocs_per_event:.2} allocations per emitted event with \
             {subscribers} subscribers (ceiling {ceiling:.0})"
        );
    }
}
