//! Input boolean helper: a user-held on/off value that behaves like a switch.
//!
//! One helper Thing accepts both `switch@1` and `helper.boolean@1` Requests and mirrors its
//! state on both schemas as retained Facts, so a Flow written against either shape sees the
//! same value without any translation layer.
//!
//! # Invariants
//!
//! - The value only ever changes through a validated Request. `helper.boolean@1` and
//!   `switch@1` payloads are plain booleans, so the only rejection possible is a malformed
//!   payload, which the SDK turns into a correlated `adapter.error@1` before this module runs.
//! - A Request that does not change the value emits nothing. The retained state already
//!   carries it, so repeating a no-op write cannot start an event storm.
//! - One critical section covers the whole write: read → compute → emit → store, all while the
//!   per-helper `parking_lot` guard is held. Emitting under the guard is safe (`emit` is
//!   synchronous and non-blocking, the bus only enqueues into route queues and never calls back
//!   into adapter code, and no `.await` is involved) and it is what guarantees that two
//!   concurrent writes can never leave the retained Fact opposite to the stored value. The
//!   value is stored only after both emits succeeded, so a refused emit (rate limit, exhausted
//!   hop budget) leaves the stored value unchanged and a caller retry re-emits instead of
//!   double-applying; if only the second mirror is refused, the next write re-emits both and
//!   heals the divergence.
//! - Both mirrors are always emitted together, so the two views can never disagree.

use std::sync::Arc;

use parking_lot::Mutex;
use serde_json::{json, Value};
use totem_adapter_sdk::schemas as sdk_schemas;
use totem_adapter_sdk::{
    AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext, SdkResult,
};

use crate::error::HelpersResult;
use crate::store::HelperStore;
use crate::{config, names, schemas};

/// Configuration for one input boolean helper.
#[derive(Debug, Clone)]
pub struct InputBooleanConfig {
    /// Absolute Thing path of this helper.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// State held at startup.
    pub initial: bool,
}

impl InputBooleanConfig {
    /// Creates an input boolean config.
    pub fn new(path: impl Into<String>, name: impl Into<String>, initial: bool) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            initial,
        }
    }

    /// Validates this helper's own configuration.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::HelpersError::InvalidName`] for an empty, padded, over-long or
    /// unprintable name, and an invalid-path error for a path that is not an absolute Totem
    /// path or exceeds [`config::MAX_PATH_LEN`]. Cross-helper rules (owned prefix, duplicate
    /// paths) are enforced by [`config::HelpersConfig::validate`].
    pub fn validate(&self) -> HelpersResult<()> {
        config::validate_name(&self.name)?;
        // Only the validation matters here; the parsed path is rebuilt by the SDK on mount.
        config::parse_path(&self.path)?;
        Ok(())
    }
}

/// Builds the `{"on": <bool>}` payload shared by `helper.boolean@1` and its `switch@1` mirror.
///
/// Keeping one constructor for both schemas is what guarantees the two views can never drift
/// apart in shape.
fn state_payload(on: bool) -> Value {
    json!({ "on": on })
}

/// Decides the outcome of one write: the value to store and whether it actually changed.
///
/// Returns `(next, changed)`. `changed` is false for a repeated write of the value already
/// held, which is what suppresses a redundant pair of Facts.
fn apply_request(current: bool, requested: bool) -> (bool, bool) {
    (requested, current != requested)
}

/// What one Request asks of the switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Write {
    /// Turn it on (`true`) or off (`false`).
    Set(bool),
    /// Flip whatever it holds when the Request is applied.
    Toggle,
}

/// Applies one validated Request to the shared state inside a single critical section.
///
/// The guard is taken once and held across read → compute → emit → store. Emitting while the
/// guard is held is deliberate and safe: `emit` is synchronous and non-blocking (the bus only
/// validates the event and enqueues it into route queues), it never re-enters adapter code, and
/// no `.await` happens while the guard is held, so there is no deadlock and no lock-ordering
/// hazard. What it buys is ordering: with a split critical section two concurrent writes could
/// emit their retained Facts in the opposite order to the values they stored, leaving
/// `helper.boolean@1` and its `switch@1` mirror reporting the older value — and, because a later
/// identical write would then look "unchanged", nothing would ever correct it.
///
/// `emit` runs before the store and the value is stored only when both emits succeeded, so a
/// refused emit (rate limit, exhausted hop budget) leaves the stored value unchanged and a
/// caller retry re-emits instead of silently double-applying. If only the *second* mirror is
/// refused the first is already on the bus; keeping the value unstored is precisely what lets
/// the next write re-emit both mirrors and heal the divergence.
///
/// # Errors
///
/// Returns the error `emit` reported; the stored value is left untouched in that case.
fn commit_write<F>(state: &Mutex<bool>, write: Write, emit: F) -> SdkResult<bool>
where
    F: FnOnce(bool) -> SdkResult<()>,
{
    let mut guard = state.lock();
    // A toggle is decided here, from the value held under the guard, never from a value a
    // caller read earlier: two toggles arriving together flip the switch twice.
    let (next, changed) = apply_request(*guard, requested(*guard, write));
    if changed {
        // Causal link back to the Request keeps the fact traceable in the provenance chain.
        emit(next)?;
    }
    // Stored only now that the retained Facts carry `next`; an unchanged write stores the value
    // it already holds.
    *guard = next;
    Ok(next)
}

/// What a write leaves the switch holding, decided from the value it holds now.
fn requested(current: bool, write: Write) -> bool {
    match write {
        Write::Set(on) => on,
        Write::Toggle => !current,
    }
}

/// The parts of one switch its handlers share.
#[derive(Clone)]
struct Shared {
    state: Arc<Mutex<bool>>,
    /// Changes take turns, so the value kept on disk is the one the switch then takes.
    turn: Arc<tokio::sync::Mutex<()>>,
    store: Arc<HelperStore>,
    path: String,
}

/// Applies one validated Request to the shared state, emits the mirrored Facts and answers.
///
/// The new value is kept on disk first: a change that could not be kept is refused and the
/// switch keeps its value (see [`crate::store::kept_change`]). The update itself happens inside
/// [`commit_write`]'s critical section, so the guard is never held across an `.await`.
async fn handle_write(req: RequestContext<()>, shared: Shared, write: Write) -> SdkResult<HandlerResponse> {
    let on = crate::store::kept_change(
        &shared.turn,
        &shared.store,
        &shared.path,
        || {
            let current = *shared.state.lock();
            let next = requested(current, write);
            Ok((next != current).then(|| state_payload(next)))
        },
        || {
            commit_write(&shared.state, write, |on| {
                req.emit_fact_caused_by(schemas::helper_boolean(), state_payload(on))?;
                req.emit_fact_caused_by(sdk_schemas::switch(), state_payload(on))?;
                Ok(())
            })
        },
    )
    .await?;

    Ok(HandlerResponse::json(state_payload(on)))
}

/// The value an input boolean starts with: what it held before the restart, else its setting.
fn starting_value(cfg: &InputBooleanConfig, store: &HelperStore) -> bool {
    store
        .saved(&cfg.path)
        .and_then(|saved| saved.get("on").and_then(Value::as_bool))
        .unwrap_or(cfg.initial)
}

/// Registers one input boolean helper on `builder`, keeping its value only while it runs.
///
/// # Errors
///
/// See [`install_with_store`].
pub fn install(
    builder: AdapterAppBuilder,
    cfg: &InputBooleanConfig,
) -> SdkResult<AdapterAppBuilder> {
    install_with_store(builder, cfg, Arc::new(HelperStore::in_memory()))
}

/// Registers one input boolean helper on `builder`, starting from the value `store` kept and
/// keeping every change there.
///
/// Schemas are registered centrally by [`crate::adapter::build_adapter`], so this only mounts
/// the Thing, publishes the initial retained state and installs the two Request handlers.
///
/// # Errors
///
/// Returns [`totem_adapter_sdk::SdkError`] when the path cannot be mounted or a route cannot
/// be registered.
pub fn install_with_store(
    builder: AdapterAppBuilder,
    cfg: &InputBooleanConfig,
    store: Arc<HelperStore>,
) -> SdkResult<AdapterAppBuilder> {
    let state: Arc<Mutex<bool>> = Arc::new(Mutex::new(starting_value(cfg, &store)));

    let init_state = Arc::clone(&state);
    let init_path = cfg.path.clone();
    let init_name = cfg.name.clone();
    let builder = builder
        .mount_thing(
            &cfg.path,
            vec![schemas::helper_boolean(), sdk_schemas::switch(), names::name()],
            vec![schemas::helper_boolean(), sdk_schemas::switch(), schemas::switch_toggle_request()],
        )?
        .on_init(move |rt: AdapterRuntime<()>| {
            let state = Arc::clone(&init_state);
            let path = init_path.clone();
            let name = init_name.clone();
            async move {
                let Some(thing) = rt.thing(&path) else {
                    tracing::error!(
                        path = %path,
                        "A switch in the hub is not set up; its first state was not published"
                    );
                    return Ok(());
                };
                names::publish(&thing, &name)?;
                // Seeded while the guard is held, so a Request that is already in flight during
                // startup can never be overtaken by the initial Facts. `emit` is synchronous and
                // never re-enters adapter code.
                let guard = state.lock();
                let on = *guard;
                thing.emit(schemas::helper_boolean(), state_payload(on))?;
                thing.emit(sdk_schemas::switch(), state_payload(on))?;
                drop(guard);
                Ok(())
            }
        });

    // The `switch@1` handler deliberately parses into this crate's strict `InputBooleanState`
    // rather than the SDK's `SwitchState`: both are `{ "on": bool }`, but only ours rejects
    // unknown fields, so a typo in a `switch@1` Request can never be silently ignored.
    let shared = Shared {
        state,
        turn: Arc::new(tokio::sync::Mutex::new(())),
        store,
        path: cfg.path.clone(),
    };
    let switch_shared = shared.clone();
    let builder = builder.on_request::<schemas::InputBooleanState, _, _>(
        &cfg.path,
        sdk_schemas::switch(),
        move |req: RequestContext<()>, payload: schemas::InputBooleanState| {
            let shared = switch_shared.clone();
            async move { handle_write(req, shared, Write::Set(payload.on)).await }
        },
    )?;

    let helper_shared = shared.clone();
    let builder = builder.on_request::<schemas::InputBooleanState, _, _>(
        &cfg.path,
        schemas::helper_boolean(),
        move |req: RequestContext<()>, payload: schemas::InputBooleanState| {
            let shared = helper_shared.clone();
            async move { handle_write(req, shared, Write::Set(payload.on)).await }
        },
    )?;

    // `switch.toggle.request@1`: the flip is decided under the guard, so toggles arriving together
    // each flip the switch once.
    builder.on_request::<schemas::SwitchToggleRequest, _, _>(
        &cfg.path,
        schemas::switch_toggle_request(),
        move |req: RequestContext<()>, _payload: schemas::SwitchToggleRequest| {
            let shared = shared.clone();
            async move { handle_write(req, shared, Write::Toggle).await }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::HelpersError;

    fn cfg(path: &str, name: &str) -> InputBooleanConfig {
        InputBooleanConfig::new(path, name, false)
    }

    #[test]
    fn accepts_a_plain_configuration() {
        assert!(cfg("/helpers/guest_mode", "Guest Mode").validate().is_ok());
    }

    #[test]
    fn rejects_an_empty_or_padded_name() {
        assert!(matches!(
            cfg("/helpers/guest_mode", "").validate().unwrap_err(),
            HelpersError::InvalidName(_)
        ));
        assert!(matches!(
            cfg("/helpers/guest_mode", "  ").validate().unwrap_err(),
            HelpersError::InvalidName(_)
        ));
        assert!(matches!(
            cfg("/helpers/guest_mode", " Guest Mode ")
                .validate()
                .unwrap_err(),
            HelpersError::InvalidName(_)
        ));
        assert!(matches!(
            cfg("/helpers/guest_mode", "Guest\nMode")
                .validate()
                .unwrap_err(),
            HelpersError::InvalidName(_)
        ));
    }

    #[test]
    fn rejects_a_bad_path() {
        assert!(matches!(
            cfg("helpers/guest_mode", "Guest Mode")
                .validate()
                .unwrap_err(),
            HelpersError::InvalidPath { .. }
        ));
        assert!(matches!(
            cfg("/helpers/../etc", "Guest Mode").validate().unwrap_err(),
            HelpersError::InvalidPath { .. }
        ));
        assert!(matches!(
            cfg("/helpers//double", "Guest Mode")
                .validate()
                .unwrap_err(),
            HelpersError::InvalidPath { .. }
        ));
    }

    #[test]
    fn rejects_an_oversized_path() {
        let long = format!("/helpers/{}", "a".repeat(config::MAX_PATH_LEN));
        assert!(matches!(
            cfg(&long, "Guest Mode").validate().unwrap_err(),
            HelpersError::TooMany { .. }
        ));
    }

    #[test]
    fn starts_from_the_value_kept_before_a_restart() {
        let store = HelperStore::in_memory();
        let porch = InputBooleanConfig::new("/helpers/porch-light", "Porch light", false);
        assert!(!starting_value(&porch, &store), "nothing kept: its setting");
        store.save("/helpers/porch-light", state_payload(true));
        assert!(starting_value(&porch, &store));
        store.save("/helpers/porch-light", json!({ "on": "yes" }));
        assert!(!starting_value(&porch, &store), "a kept value of the wrong shape is ignored");
    }

    #[test]
    fn a_write_reports_whether_the_value_changed() {
        assert_eq!(apply_request(false, true), (true, true));
        assert_eq!(apply_request(true, false), (false, true));
        assert_eq!(apply_request(true, true), (true, false));
        assert_eq!(apply_request(false, false), (false, false));
    }

    #[test]
    fn payload_is_a_single_boolean_field() {
        let value = state_payload(true);
        assert_eq!(value, json!({ "on": true }));
        let object = value.as_object().expect("payload is an object");
        assert_eq!(object.len(), 1, "payload must carry only `on`");
        assert_eq!(object.get("on"), Some(&json!(true)));
        assert_eq!(state_payload(false), json!({ "on": false }));
    }

    #[test]
    fn request_payloads_deserialize_into_the_two_accepted_shapes() {
        let switch: sdk_schemas::SwitchState =
            serde_json::from_value(json!({ "on": true })).expect("switch@1 payload");
        assert!(switch.on);
        let helper: schemas::InputBooleanState =
            serde_json::from_value(json!({ "on": false })).expect("helper.boolean@1 payload");
        assert!(!helper.on);
        // `helper.boolean@1` is strict: a typo must be rejected, never silently ignored.
        assert!(serde_json::from_value::<schemas::InputBooleanState>(
            json!({ "on": true, "off": false })
        )
        .is_err());
    }

    // ----- commit_write ---------------------------------------------------

    /// Sink of every value handed to the emit closure, in the order it was emitted.
    type Recorded = Arc<Mutex<Vec<bool>>>;

    /// Returns a fresh sink plus an emit closure that appends to it and asserts the state guard
    /// is still held while it runs.
    fn recorder(state: &Arc<Mutex<bool>>) -> (Recorded, impl Fn(bool) -> SdkResult<()>) {
        let seen: Recorded = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let probe = Arc::clone(state);
        (seen, move |on: bool| -> SdkResult<()> {
            assert!(
                probe.try_lock().is_none(),
                "the emit must happen while the state guard is still held"
            );
            sink.lock().push(on);
            Ok(())
        })
    }

    #[test]
    fn commit_write_emits_inside_the_guard_and_stores_the_new_value() {
        let state = Arc::new(Mutex::new(false));
        let (seen, emit) = recorder(&state);

        let on = commit_write(&state, Write::Set(true), emit).expect("write");

        assert!(on, "the answered value is the requested one");
        assert!(*state.lock(), "the requested value must be stored");
        assert_eq!(*seen.lock(), vec![true], "exactly one pair of Facts");
    }

    #[test]
    fn commit_write_stays_silent_when_the_value_does_not_change() {
        let state = Arc::new(Mutex::new(true));
        let (seen, emit) = recorder(&state);

        let on = commit_write(&state, Write::Set(true), emit).expect("no-op write");

        assert!(on);
        assert!(seen.lock().is_empty(), "a repeated write must emit nothing");
    }

    #[test]
    fn commit_write_leaves_the_stored_value_untouched_when_the_emit_is_refused() {
        let state = Arc::new(Mutex::new(false));

        let err = commit_write(&state, Write::Set(true), |_on| {
            Err(totem_adapter_sdk::SdkError::handler(
                "rate_limited",
                "bus refused the Fact",
            ))
        })
        .unwrap_err();

        assert_eq!(err.error_code(), "rate_limited");
        assert!(
            !*state.lock(),
            "a refused emit must leave the stored value and the retained Fact in agreement"
        );
        // A retry therefore still sees a change and re-emits instead of double-applying.
        let (seen, emit) = recorder(&state);
        commit_write(&state, Write::Set(true), emit).expect("retry");
        assert_eq!(*seen.lock(), vec![true]);
        assert!(*state.lock());
    }

    #[test]
    fn commit_write_is_atomic_so_concurrent_writes_never_publish_out_of_order() {
        // Each Fact is emitted inside the critical section that stored its value, so the last
        // Fact recorded is always the value the state ended on.
        let state = Arc::new(Mutex::new(false));
        let seen: Recorded = Arc::new(Mutex::new(Vec::new()));

        let mut workers = Vec::new();
        for worker in 0..8 {
            let state = Arc::clone(&state);
            let seen = Arc::clone(&seen);
            workers.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    let sink = Arc::clone(&seen);
                    commit_write(&state, Write::Set(worker % 2 == 0), move |on| {
                        sink.lock().push(on);
                        Ok(())
                    })
                    .expect("write");
                }
            }));
        }
        for worker in workers {
            worker.join().expect("worker");
        }

        let recorded = seen.lock();
        let last = *recorded.last().expect("at least one Fact");
        assert_eq!(
            last,
            *state.lock(),
            "the retained Fact must never trail the stored value"
        );
    }
}
