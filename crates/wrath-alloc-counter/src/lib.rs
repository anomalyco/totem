//! A counting global allocator for allocation tests.
//!
//! A test binary installs it with
//! `#[global_allocator] static A: CountingAllocator = CountingAllocator;` and wraps the code
//! it measures in [`measure_allocations`]. The counter sees every thread in the process, so a
//! measuring test belongs in its own test binary.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static COUNTING_ENABLED: AtomicBool = AtomicBool::new(false);

/// Forwards to the system allocator and counts allocations while counting is on.
pub struct CountingAllocator;

fn count(bytes: usize) {
    if COUNTING_ENABLED.load(Ordering::Relaxed) {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

#[allow(unsafe_code)]
// SAFETY: every method forwards the caller's arguments unchanged to `System`, which upholds
// the `GlobalAlloc` contract; the only addition is an atomic counter update.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Runs `f` with counting on and returns `(allocations, bytes)` made while it ran.
///
/// Counts nothing unless [`CountingAllocator`] is the process's global allocator.
pub fn measure_allocations<F: FnOnce()>(f: F) -> (u64, u64) {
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
