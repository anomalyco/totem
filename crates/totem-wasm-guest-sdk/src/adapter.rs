//! The [`GuestAdapter`] trait and the machinery behind [`export_adapter!`](crate::export_adapter).
//!
//! A sandboxed Totem Adapter is a WebAssembly component implementing the
//! `totem:adapter@0.1.0` world: it exports `init` and `on-event` and imports the
//! capability-gated `host` interface. Implement [`GuestAdapter`] and hand the type
//! to [`export_adapter!`](crate::export_adapter); everything else is glue.
//!
//! The exported functions have no receiver, so the single Adapter instance lives
//! in a `static Mutex<Option<T>>`. The helpers below acquire that Mutex without
//! ever panicking: a poisoned lock or a re-entrant call yields a structured
//! [`AdapterError`] (codes `adapter_state_poisoned` and `adapter_reentered`)
//! instead of unwinding across the Component Model boundary.

use std::sync::{Mutex, MutexGuard, TryLockError};

use crate::types::{AdapterError, AdapterResult, EventEnvelope};

/// Behaviour of a sandboxed Totem Adapter.
///
/// Implement this trait and export it with [`export_adapter!`](crate::export_adapter).
///
/// Every Event handed to [`on_event`](GuestAdapter::on_event) already passed the
/// host's `Grant`, `Route` and `Schema` checks, so an implementation validates
/// only payload semantics. Returning an error aborts just that Event; the host
/// keeps the Adapter running and surfaces the error in telemetry.
pub trait GuestAdapter: Default + 'static {
    /// Called once after instantiation, before any Event is delivered.
    ///
    /// Emit the Adapter's initial facts (for example a Thing becoming available)
    /// here. The default implementation does nothing.
    fn init(&mut self) -> AdapterResult<()> {
        Ok(())
    }

    /// Handle one routed Event.
    ///
    /// The Thing, Path and Schema are already authenticated by the host; use
    /// [`EventEnvelope::payload`] to decode the payload against its Schema.
    fn on_event(&mut self, event: EventEnvelope) -> AdapterResult<()>;
}

fn adapter_error(code: &str, message: &str) -> AdapterError {
    AdapterError::new(code.to_string(), message.to_string())
}

fn lock<'a, A>(slot: &'a Mutex<Option<A>>) -> AdapterResult<MutexGuard<'a, Option<A>>> {
    match slot.try_lock() {
        Ok(guard) => Ok(guard),
        Err(TryLockError::Poisoned(_)) => Err(adapter_error(
            "adapter_state_poisoned",
            "Adapter state lock was poisoned by an earlier panicked call",
        )),
        Err(TryLockError::WouldBlock) => Err(adapter_error(
            "adapter_reentered",
            "Adapter is already handling a call on this thread",
        )),
    }
}

/// Reset the Adapter to a fresh [`Default`] instance and run its `init`.
///
/// Used by the bridge that [`export_adapter!`](crate::export_adapter) generates.
#[doc(hidden)]
pub fn adapter_init<A: GuestAdapter>(slot: &Mutex<Option<A>>) -> AdapterResult<()> {
    let mut guard = lock(slot)?;
    *guard = Some(A::default());
    match guard.as_mut() {
        Some(adapter) => adapter.init(),
        None => Err(adapter_error(
            "adapter_state_unavailable",
            "Adapter instance could not be created",
        )),
    }
}

/// Deliver one Event to the Adapter instance, creating it on first use.
///
/// Used by the bridge that [`export_adapter!`](crate::export_adapter) generates.
#[doc(hidden)]
pub fn adapter_on_event<A: GuestAdapter>(
    slot: &Mutex<Option<A>>,
    event: EventEnvelope,
) -> AdapterResult<()> {
    let mut guard = lock(slot)?;
    guard.get_or_insert_with(A::default).on_event(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct RecordingAdapter {
        inits: usize,
        /// Schema of every Event seen, in delivery order.
        seen: Vec<String>,
    }

    impl GuestAdapter for RecordingAdapter {
        fn init(&mut self) -> AdapterResult<()> {
            self.inits += 1;
            Ok(())
        }

        fn on_event(&mut self, event: EventEnvelope) -> AdapterResult<()> {
            self.seen.push(event.schema);
            Ok(())
        }
    }

    #[derive(Default)]
    struct DefaultInitAdapter;

    impl GuestAdapter for DefaultInitAdapter {
        fn on_event(&mut self, _event: EventEnvelope) -> AdapterResult<()> {
            Ok(())
        }
    }

    fn event(schema: &str) -> EventEnvelope {
        EventEnvelope {
            id: "evt".to_string(),
            thing_id: "thing".to_string(),
            path: "/adapters/demo/x".to_string(),
            schema: schema.to_string(),
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            payload_json: "{}".to_string(),
            trace_id: "trace".to_string(),
            caused_by: None,
            emitter: "demo".to_string(),
        }
    }

    #[test]
    fn default_init_succeeds() {
        let mut adapter = DefaultInitAdapter;
        assert!(adapter.init().is_ok());
        assert!(adapter.on_event(event("reading@1")).is_ok());
    }

    #[test]
    fn slot_init_resets_state_on_every_call() {
        let slot: Mutex<Option<RecordingAdapter>> = Mutex::new(None);
        assert!(adapter_init(&slot).is_ok());
        assert!(adapter_init(&slot).is_ok());
        let guard = slot.lock().expect("test lock");
        let adapter = guard.as_ref().expect("instance");
        assert_eq!(adapter.inits, 1, "a fresh instance is created each init");
        assert!(adapter.seen.is_empty());
    }

    #[derive(Default)]
    struct FailingAdapter;

    impl GuestAdapter for FailingAdapter {
        fn init(&mut self) -> AdapterResult<()> {
            Err(AdapterError::new("init_failed", "Adapter refused to start"))
        }

        fn on_event(&mut self, _event: EventEnvelope) -> AdapterResult<()> {
            Ok(())
        }
    }

    #[test]
    fn slot_init_propagates_adapter_errors() {
        let failing: Mutex<Option<FailingAdapter>> = Mutex::new(None);
        let error = adapter_init(&failing).expect_err("init should fail");
        assert_eq!(error.code, "init_failed");
        assert_eq!(error.message, "Adapter refused to start");
    }

    #[test]
    fn slot_delivers_events_and_creates_the_instance_lazily() {
        let slot: Mutex<Option<RecordingAdapter>> = Mutex::new(None);
        assert!(adapter_on_event(&slot, event("reading@1")).is_ok());
        assert!(adapter_on_event(&slot, event("switch@1")).is_ok());
        let guard = slot.lock().expect("test lock");
        let adapter = guard.as_ref().expect("instance");
        assert_eq!(adapter.seen, vec!["reading@1", "switch@1"]);
    }

    #[test]
    fn poisoned_lock_is_reported_without_panicking() {
        let slot: Mutex<Option<RecordingAdapter>> = Mutex::new(None);
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = slot.lock().expect("test lock");
            panic!("poison the lock");
        }));
        assert!(poisoned.is_err());

        let error = adapter_init(&slot).expect_err("poisoned lock should error");
        assert_eq!(error.code, "adapter_state_poisoned");

        let error =
            adapter_on_event(&slot, event("reading@1")).expect_err("poisoned lock should error");
        assert_eq!(error.code, "adapter_state_poisoned");
    }

    #[test]
    fn reentrant_call_is_reported_without_panicking() {
        static DEPTH: AtomicUsize = AtomicUsize::new(0);

        struct ReentrantAdapter;

        impl Default for ReentrantAdapter {
            fn default() -> Self {
                Self
            }
        }

        impl GuestAdapter for ReentrantAdapter {
            fn on_event(&mut self, _event: EventEnvelope) -> AdapterResult<()> {
                DEPTH.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        // Re-entrancy is what an Adapter doing host work while its own slot is
        // held looks like from the bridge's point of view.
        let slot: Mutex<Option<ReentrantAdapter>> = Mutex::new(None);
        let guard = slot.lock().expect("test lock");
        let error = adapter_on_event(&slot, event("reading@1")).expect_err("reentry should error");
        assert_eq!(error.code, "adapter_reentered");
        assert_eq!(DEPTH.load(Ordering::SeqCst), 0);
        drop(guard);
    }
}
