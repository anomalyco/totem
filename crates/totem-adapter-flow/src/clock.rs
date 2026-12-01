//! Injectable monotonic clock abstraction for `totem-adapter-flow` timers.
//!
//! Production runs use [`SystemFlowClock`] backed by Tokio's monotonic timer wheel.
//! Tests can inject [`VirtualFlowClock`] to advance multi-minute `Hold` and
//! `Debounce` windows deterministically in microseconds without wall-clock sleeps.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::watch;

/// Injectable monotonic clock driving Flow `Hold` and `Debounce` timers.
#[async_trait]
pub trait FlowClock: Send + Sync + fmt::Debug + 'static {
    /// Returns the monotonic elapsed duration since this clock's epoch.
    fn now(&self) -> Duration;

    /// Suspends until `self.now() >= deadline`.
    async fn sleep_until(&self, deadline: Duration);
}

/// Real monotonic clock backed by `tokio::time::Instant` and `tokio::time::sleep_until`.
#[derive(Debug)]
pub struct SystemFlowClock {
    epoch: tokio::time::Instant,
}

impl Default for SystemFlowClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemFlowClock {
    /// Creates a new real-time monotonic clock anchored at the current instant.
    pub fn new() -> Self {
        Self {
            epoch: tokio::time::Instant::now(),
        }
    }
}

#[async_trait]
impl FlowClock for SystemFlowClock {
    fn now(&self) -> Duration {
        self.epoch.elapsed()
    }

    async fn sleep_until(&self, deadline: Duration) {
        tokio::time::sleep_until(self.epoch + deadline).await;
    }
}

/// Deterministic virtual monotonic clock for fast, flake-free Flow timer tests.
///
/// Advancing time immediately wakes all pending `sleep_until` futures whose
/// deadlines have been reached.
pub struct VirtualFlowClock {
    inner: Mutex<Duration>,
    tx: watch::Sender<Duration>,
}

impl fmt::Debug for VirtualFlowClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualFlowClock")
            .field("elapsed", &*self.inner.lock())
            .finish()
    }
}

impl Default for VirtualFlowClock {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualFlowClock {
    /// Creates a virtual clock starting at `Duration::ZERO`.
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(Duration::ZERO);
        Self {
            inner: Mutex::new(Duration::ZERO),
            tx,
        }
    }

    /// Advances the virtual clock monotonically by `delta` and wakes waiting timers.
    pub fn advance(&self, delta: Duration) -> Duration {
        let next = {
            let mut guard = self.inner.lock();
            *guard = guard.saturating_add(delta);
            *guard
        };
        let _ = self.tx.send(next);
        next
    }

    /// Advances the virtual clock by `secs` seconds.
    pub fn advance_secs(&self, secs: u64) -> Duration {
        self.advance(Duration::from_secs(secs))
    }

    /// Advances the virtual clock by `mins` minutes.
    pub fn advance_mins(&self, mins: u64) -> Duration {
        self.advance(Duration::from_secs(mins.saturating_mul(60)))
    }

    /// Sets the virtual clock to `target` if `target` is greater than the current elapsed time.
    pub fn set(&self, target: Duration) -> Duration {
        let next = {
            let mut guard = self.inner.lock();
            if target > *guard {
                *guard = target;
            }
            *guard
        };
        let _ = self.tx.send(next);
        next
    }
}

#[async_trait]
impl FlowClock for VirtualFlowClock {
    fn now(&self) -> Duration {
        *self.inner.lock()
    }

    async fn sleep_until(&self, deadline: Duration) {
        let mut rx = self.tx.subscribe();
        loop {
            if *rx.borrow_and_update() >= deadline {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}
