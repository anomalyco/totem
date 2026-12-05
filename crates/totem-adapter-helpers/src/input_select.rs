//! Input select helper: one retained, allowlisted option that a Flow or user can select or
//! cycle through with `helper.select.request@1`.
//!
//! The helper owns exactly one Thing at its configured path. It emits a retained
//! `helper.select@1` Fact carrying both the selected option and the strict allowlist it came
//! from, so a client that attaches later can render the whole control without guessing.
//!
//! Invariants this module enforces:
//!
//! - The selected option is *always* one of the configured options. A `select` Request naming
//!   anything else is rejected with [`HelpersError::UnknownOption`] and changes nothing.
//! - Cycling wraps deterministically and never reads outside the allowlist
//!   (see [`cycle_index`] and [`resolve_option`]).
//! - Every Request is validated before any state is mutated; a rejected Request leaves the
//!   helper exactly as it was.
//! - A retained state Fact is emitted on startup and on every actual change, and never on a
//!   no-op, so observers are not woken with duplicate state.
//! - Every Request is applied in ONE critical section: the current option is read, the Request
//!   is validated, the target is computed, the retained state Fact is emitted and only then
//!   stored, all while the same lock is still held (see `apply_locked`). Two concurrent
//!   `next`/`previous` Requests therefore advance the allowlist by two steps, never one, and the
//!   retained Fact can never disagree with the stored option. Emitting before storing means a
//!   Fact the bus refuses leaves the helper untouched, so a caller that retries the Request
//!   advances the allowlist exactly once.

use std::collections::BTreeSet;
use std::sync::Arc;

use parking_lot::Mutex;
use serde_json::{json, Value};
use totem_adapter_sdk::{
    AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};

use crate::config::{parse_path, validate_name, MAX_SELECT_OPTIONS};
use crate::error::{HelpersError, HelpersResult};
use crate::schemas::{self, InputSelectRequest, InputSelectState, SelectAction};
use crate::names;
use crate::store::HelperStore;

/// Maximum length of a single option, in characters.
///
/// Options are rendered in a UI and carried in every retained state Fact, so an unbounded
/// option would let one helper dominate the bus.
const MAX_OPTION_CHARS: usize = 64;

/// Configuration for one input select helper.
#[derive(Debug, Clone)]
pub struct InputSelectConfig {
    /// Absolute Thing path of this helper.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Strict allowlist of options.
    pub options: Vec<String>,
    /// Option held at startup; defaults to the first option.
    pub initial: Option<String>,
}

impl InputSelectConfig {
    /// Creates an input select config.
    ///
    /// The helper starts on the first option until [`InputSelectConfig::with_initial`] says
    /// otherwise.
    pub fn new(path: impl Into<String>, name: impl Into<String>, options: Vec<String>) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            options,
            initial: None,
        }
    }

    /// Sets the option held at startup.
    pub fn with_initial(mut self, option: impl Into<String>) -> Self {
        self.initial = Some(option.into());
        self
    }

    /// Validates this helper's own configuration.
    ///
    /// # Errors
    ///
    /// Returns the first violation found: an invalid name or path, an empty allowlist, more
    /// than [`MAX_SELECT_OPTIONS`] options, an option that is empty, over-long or contains a
    /// control character, a duplicated option, or an `initial` that is not on the allowlist.
    pub fn validate(&self) -> HelpersResult<()> {
        validate_name(&self.name)?;
        parse_path(&self.path)?;

        if self.options.is_empty() {
            return Err(HelpersError::Config(
                "an input select needs at least one option".to_owned(),
            ));
        }
        if self.options.len() > MAX_SELECT_OPTIONS {
            return Err(HelpersError::TooMany {
                what: "select options",
                actual: self.options.len(),
                max: MAX_SELECT_OPTIONS,
            });
        }

        for option in &self.options {
            if option.trim().is_empty()
                || option.chars().count() > MAX_OPTION_CHARS
                || option.chars().any(char::is_control)
            {
                return Err(HelpersError::Invalid(format!("invalid option '{option}'")));
            }
        }

        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for option in &self.options {
            if !seen.insert(option.as_str()) {
                return Err(HelpersError::Config(format!("duplicate option '{option}'")));
            }
        }

        if let Some(initial) = &self.initial {
            if !self.options.iter().any(|option| option == initial) {
                return Err(HelpersError::UnknownOption(initial.clone()));
            }
        }

        Ok(())
    }
}

/// Returns the option index one step away from `current`, wrapping at both ends.
///
/// `forward` steps towards the end of the allowlist and wraps from the last entry back to the
/// first; stepping backwards wraps from the first entry to the last. An out-of-range `current`
/// is folded into range first, and an empty allowlist (`len == 0`) yields `0`, so this never
/// panics and never overflows regardless of the arguments.
pub fn cycle_index(current: usize, len: usize, forward: bool) -> usize {
    if len == 0 {
        return 0;
    }
    let current = current % len;
    if forward {
        current.saturating_add(1) % len
    } else if current == 0 {
        len - 1
    } else {
        current - 1
    }
}

/// Resolves the option a validated Request targets, without touching any state.
///
/// `current` is the option held right now. For [`SelectAction::Select`] the requested option
/// must be present on the allowlist; for [`SelectAction::Next`] and
/// [`SelectAction::Previous`] the allowlist is cycled from `current`'s position. A `current`
/// value that is somehow absent from the allowlist is treated as index `0`, so a cycling
/// Request can never read outside the list.
///
/// # Errors
///
/// Returns [`HelpersError::MissingValue`] when a `select` carries no option,
/// [`HelpersError::UnknownOption`] when the requested option is not on the allowlist, and
/// [`HelpersError::Invalid`] when the computed index is outside the allowlist (only reachable
/// with an empty allowlist, which [`InputSelectConfig::validate`] forbids).
pub fn resolve_option(
    options: &[String],
    current: &str,
    action: SelectAction,
    requested: Option<String>,
) -> HelpersResult<String> {
    match action {
        SelectAction::Select => {
            let option = requested.ok_or_else(|| {
                HelpersError::MissingValue("select requires an option".to_owned())
            })?;
            if !options.iter().any(|allowed| allowed == &option) {
                return Err(HelpersError::UnknownOption(option));
            }
            Ok(option)
        }
        SelectAction::Next | SelectAction::Previous => {
            let forward = matches!(action, SelectAction::Next);
            let current_index = options
                .iter()
                .position(|allowed| allowed == current)
                .unwrap_or(0);
            let target = cycle_index(current_index, options.len(), forward);
            options.get(target).cloned().ok_or_else(|| {
                HelpersError::Invalid(format!(
                    "option index {target} is outside the allowlist of {} options",
                    options.len()
                ))
            })
        }
    }
}

/// Applies one Request to `current` and reports the outcome, without touching any state.
///
/// Returns the target option together with whether it actually differs from `current`. A
/// rejected Request returns an error and no target at all, so a caller can never mutate or emit
/// on its behalf.
///
/// # Errors
///
/// Returns [`HelpersError::MissingValue`] when a `select` carries no option,
/// [`HelpersError::UnknownOption`] when the requested option is not on the allowlist, and
/// [`HelpersError::Invalid`] when the allowlist is empty.
fn apply(
    options: &[String],
    current: &str,
    payload: &InputSelectRequest,
) -> HelpersResult<(String, bool)> {
    // Validation happens before any mutation: an invalid Request must leave the helper exactly
    // as it was, and must not emit anything.
    let target = resolve_option(options, current, payload.action, payload.option.clone())?;
    let changed = target != current;
    Ok((target, changed))
}

/// Applies one Request to the shared option inside a single critical section and returns the
/// state to answer with.
///
/// The whole read-modify-publish is atomic: the guard is taken once and held across
/// read → validate → compute → emit → store. The SDK runs up to 64 Request handlers
/// concurrently, so a split critical section would let two concurrent `next` Requests both read
/// the same option and both store the same target, advancing the allowlist by one step instead
/// of two.
///
/// Emitting while the guard is held is deliberate and safe: `emit` is synchronous and
/// non-blocking (the bus only validates the event and enqueues it into route queues) and it
/// never re-enters adapter code, so there is no deadlock and no lock-ordering hazard. What it
/// does buy is that the retained Fact and the stored option can never be reordered by two
/// concurrent handlers. No `.await` happens while the guard is held.
///
/// # Emit first, store only on success
///
/// The Fact is published **before** the new option is stored, and the store happens only when
/// `emit` returned `Ok`. The bus can refuse a Fact (exhausted hop budget, rate limit, revoked
/// grant); storing first would then leave a changed option behind a stale retained Fact, and a
/// caller that retried the Request would advance the allowlist a second time. Emitting first
/// keeps the two in step: a refused emit leaves the helper exactly as it was, so the retained
/// Fact and the stored option still agree and a retry advances the allowlist exactly once.
///
/// `emit` is called only when the option actually changed; a rejected Request returns an error
/// before anything is emitted or stored, so a rejected Request mutates nothing and emits
/// nothing.
///
/// # Errors
///
/// Returns the validation failure as an [`SdkError`] carrying the stable
/// [`HelpersError::code`], or the error `emit` reported. In both cases the stored option is
/// unchanged.
fn apply_locked<F>(
    current: &Mutex<String>,
    options: &[String],
    payload: &InputSelectRequest,
    emit: F,
) -> SdkResult<InputSelectState>
where
    F: FnOnce(&InputSelectState) -> SdkResult<()>,
{
    let mut guard = current.lock();
    let (target, changed) = apply(options, guard.as_str(), payload)?;
    let state = InputSelectState {
        option: if changed {
            target.clone()
        } else {
            guard.clone()
        },
        options: options.to_vec(),
    };
    if changed {
        // Publish first: only a Fact the bus accepted may become the stored option.
        emit(&state)?;
        *guard = target;
    }
    Ok(state)
}

/// Registers one input select helper on `builder`.
///
/// The configuration is validated again here so `install` can never observe an allowlist it
/// would have to index into; schemas are registered centrally by `crate::adapter`.
///
/// # Errors
///
/// Returns [`SdkError`] when the configuration is invalid, the Thing cannot be mounted, or the
/// Request route cannot be registered.
pub fn install(
    builder: AdapterAppBuilder,
    cfg: &InputSelectConfig,
) -> SdkResult<AdapterAppBuilder> {
    install_with_store(builder, cfg, Arc::new(HelperStore::in_memory()))
}

/// The option an input select starts on: the one it held before the restart when that is
/// still one of its options, else its setting.
fn saved_option(cfg: &InputSelectConfig, store: &HelperStore) -> Option<String> {
    store
        .saved(&cfg.path)
        .and_then(|saved| saved.get("option").and_then(Value::as_str).map(str::to_owned))
        .filter(|option| cfg.options.contains(option))
}

/// [`install`], starting from the option `store` kept and keeping every change there.
///
/// # Errors
///
/// See [`install`].
pub fn install_with_store(
    builder: AdapterAppBuilder,
    cfg: &InputSelectConfig,
    store: Arc<HelperStore>,
) -> SdkResult<AdapterAppBuilder> {
    cfg.validate()?;

    // `validate` guarantees a non-empty allowlist; the `ok_or_else` keeps `install` panic-free
    // even if it is ever called without validation.
    let seed = match saved_option(cfg, &store).or_else(|| cfg.initial.clone()) {
        Some(option) => option,
        None => cfg.options.first().cloned().ok_or_else(|| {
            HelpersError::Config("an input select needs at least one option".to_owned())
        })?,
    };

    let options = Arc::new(cfg.options.clone());
    let current: Arc<Mutex<String>> = Arc::new(Mutex::new(seed));
    let path = cfg.path.clone();

    // Mount the Thing first: it declares `helper.select@1` as emitted (which is what grants
    // this adapter the Emit right for its own state Fact) and `helper.select.request@1` as
    // accepted. Without this the helper would have no Thing to publish state on.
    let builder = builder.mount_thing(
        &cfg.path,
        vec![schemas::helper_select(), names::name()],
        // Its own state report too, so a scene that kept it can put it back.
        vec![schemas::helper_select_request(), schemas::helper_select()],
    )?;

    let init_options = Arc::clone(&options);
    let init_current = Arc::clone(&current);
    let init_path = path.clone();
    let init_name = cfg.name.clone();
    let builder = builder.on_init(move |rt: AdapterRuntime<()>| {
        let options = Arc::clone(&init_options);
        let current = Arc::clone(&init_current);
        let path = init_path.clone();
        let name = init_name.clone();
        async move {
            let thing = rt.thing(&path).ok_or_else(|| {
                SdkError::handler(
                    "thing_not_mounted",
                    format!("input select '{path}' was not mounted before startup"),
                )
            })?;
            names::publish(&thing, &name)?;
            // Emitted while the guard is held, for the same reason as in `apply_locked`: a
            // Request can already be in flight during startup, and the retained Fact must never
            // be overtaken by one. `emit` is synchronous and never re-enters adapter code.
            let guard = current.lock();
            let state = InputSelectState {
                option: guard.clone(),
                options: options.as_ref().clone(),
            };
            thing.emit_typed(&state)?;
            Ok(())
        }
    });

    let put_back_options = Arc::clone(&options);
    let put_back_current = Arc::clone(&current);
    let put_back_store = Arc::clone(&store);
    let put_back_path = path.clone();
    let builder = builder.on_request::<InputSelectState, _, _>(
        &cfg.path,
        schemas::helper_select(),
        move |req: RequestContext<()>, kept: InputSelectState| {
            let options = Arc::clone(&put_back_options);
            let current = Arc::clone(&put_back_current);
            let store = Arc::clone(&put_back_store);
            let path = put_back_path.clone();
            // The kept option is chosen as it would be asked for: only while it is still one of
            // this choice's own options, whatever list the scene saw.
            let request = InputSelectRequest {
                action: SelectAction::Select,
                option: Some(kept.option),
            };
            async move {
                let state = apply_locked(&current, options.as_ref(), &request, |state| {
                    req.emit_typed_fact_caused_by(state).map(|_id| ())?;
                    store.save(&path, json!({ "option": state.option }));
                    Ok(())
                })?;
                HandlerResponse::typed(&state)
            }
        },
    )?;

    let handler_options = Arc::clone(&options);
    let handler_current = Arc::clone(&current);
    builder.on_request::<InputSelectRequest, _, _>(
        &cfg.path,
        schemas::helper_select_request(),
        move |req: RequestContext<()>, payload: InputSelectRequest| {
            let options = Arc::clone(&handler_options);
            let current = Arc::clone(&handler_current);
            let store = Arc::clone(&store);
            let path = path.clone();
            async move {
                // One critical section covers read → validate → store → emit; see `apply_locked`.
                let state = apply_locked(&current, options.as_ref(), &payload, |state| {
                    req.emit_typed_fact_caused_by(state).map(|_id| ())?;
                    // Kept while the guard is still held, so two quick writes reach the store
                    // in order.
                    store.save(&path, json!({ "option": state.option }));
                    Ok(())
                })?;
                HandlerResponse::typed(&state)
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> Vec<String> {
        vec!["home".to_owned(), "away".to_owned(), "night".to_owned()]
    }

    #[test]
    fn starts_on_the_option_kept_before_a_restart_while_it_is_still_an_option() {
        let store = HelperStore::in_memory();
        let mode = InputSelectConfig::new("/helpers/mode", "Mode", options());
        assert_eq!(saved_option(&mode, &store), None);
        store.save("/helpers/mode", json!({ "option": "night" }));
        assert_eq!(saved_option(&mode, &store).as_deref(), Some("night"));
        let fewer = InputSelectConfig::new(
            "/helpers/mode",
            "Mode",
            vec!["home".to_owned(), "away".to_owned()],
        );
        assert_eq!(saved_option(&fewer, &store), None, "an option since removed is not used");
    }

    #[test]
    fn cycle_index_walks_forward_and_wraps() {
        assert_eq!(cycle_index(0, 3, true), 1);
        assert_eq!(cycle_index(1, 3, true), 2);
        assert_eq!(cycle_index(2, 3, true), 0);
    }

    #[test]
    fn cycle_index_walks_backward_and_wraps() {
        assert_eq!(cycle_index(0, 3, false), 2);
        assert_eq!(cycle_index(1, 3, false), 0);
        assert_eq!(cycle_index(2, 3, false), 1);
    }

    #[test]
    fn cycle_index_handles_degenerate_lengths() {
        assert_eq!(cycle_index(0, 0, true), 0);
        assert_eq!(cycle_index(5, 0, false), 0);
        assert_eq!(cycle_index(0, 1, true), 0);
        assert_eq!(cycle_index(0, 1, false), 0);
        // Out-of-range `current` is folded into range instead of panicking or overflowing.
        // `usize::MAX % 3 == 0`, so stepping forward lands on index 1.
        assert_eq!(cycle_index(usize::MAX, 3, true), 1);
        // `7 % 3 == 1`, so stepping backward lands on index 0.
        assert_eq!(cycle_index(7, 3, false), 0);
        assert_eq!(cycle_index(8, 3, false), 1);
    }

    #[test]
    fn resolve_option_selects_only_allowlisted_options() {
        let list = options();
        let picked = resolve_option(
            &list,
            "home",
            SelectAction::Select,
            Some("night".to_owned()),
        );
        assert_eq!(picked.unwrap(), "night");
    }

    #[test]
    fn resolve_option_rejects_unknown_and_missing_values() {
        let list = options();
        assert!(matches!(
            resolve_option(
                &list,
                "home",
                SelectAction::Select,
                Some("party".to_owned())
            ),
            Err(HelpersError::UnknownOption(_))
        ));
        assert!(matches!(
            resolve_option(&list, "home", SelectAction::Select, None),
            Err(HelpersError::MissingValue(_))
        ));
    }

    #[test]
    fn resolve_option_cycles_from_the_current_option() {
        let list = options();
        assert_eq!(
            resolve_option(&list, "home", SelectAction::Next, None).unwrap(),
            "away"
        );
        assert_eq!(
            resolve_option(&list, "night", SelectAction::Next, None).unwrap(),
            "home"
        );
        assert_eq!(
            resolve_option(&list, "home", SelectAction::Previous, None).unwrap(),
            "night"
        );
    }

    #[test]
    fn resolve_option_treats_an_unknown_current_as_the_first_option() {
        let list = options();
        assert_eq!(
            resolve_option(&list, "gone", SelectAction::Next, None).unwrap(),
            "away"
        );
        assert_eq!(
            resolve_option(&list, "gone", SelectAction::Previous, None).unwrap(),
            "night"
        );
    }

    #[test]
    fn resolve_option_errors_instead_of_indexing_an_empty_allowlist() {
        assert!(matches!(
            resolve_option(&[], "home", SelectAction::Next, None),
            Err(HelpersError::Invalid(_))
        ));
    }

    #[test]
    fn validate_accepts_a_well_formed_select() {
        let cfg = InputSelectConfig::new("/helpers/mode", "Mode", options()).with_initial("away");
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_rejects_an_empty_allowlist() {
        let cfg = InputSelectConfig::new("/helpers/mode", "Mode", Vec::new());
        assert!(matches!(cfg.validate(), Err(HelpersError::Config(_))));
    }

    #[test]
    fn validate_rejects_too_many_options() {
        let many = (0..=MAX_SELECT_OPTIONS)
            .map(|i| format!("option {i}"))
            .collect::<Vec<_>>();
        let cfg = InputSelectConfig::new("/helpers/mode", "Mode", many);
        assert!(matches!(
            cfg.validate(),
            Err(HelpersError::TooMany {
                what: "select options",
                ..
            })
        ));
    }

    #[test]
    fn validate_rejects_blank_overlong_and_control_character_options() {
        for bad in ["", "   ", "tab\there", "line\nbreak"] {
            let cfg = InputSelectConfig::new("/helpers/mode", "Mode", vec![bad.to_owned()]);
            assert!(
                matches!(cfg.validate(), Err(HelpersError::Invalid(_))),
                "option {bad:?} must be rejected"
            );
        }

        let long = "x".repeat(MAX_OPTION_CHARS + 1);
        let cfg = InputSelectConfig::new("/helpers/mode", "Mode", vec![long]);
        assert!(matches!(cfg.validate(), Err(HelpersError::Invalid(_))));

        let edge = "x".repeat(MAX_OPTION_CHARS);
        let cfg = InputSelectConfig::new("/helpers/mode", "Mode", vec![edge]);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_rejects_duplicate_options() {
        let cfg = InputSelectConfig::new(
            "/helpers/mode",
            "Mode",
            vec!["home".to_owned(), "home".to_owned()],
        );
        assert!(matches!(cfg.validate(), Err(HelpersError::Config(_))));
    }

    #[test]
    fn validate_rejects_an_initial_option_off_the_allowlist() {
        let cfg = InputSelectConfig::new("/helpers/mode", "Mode", options()).with_initial("party");
        assert!(matches!(
            cfg.validate(),
            Err(HelpersError::UnknownOption(_))
        ));
    }

    #[test]
    fn validate_rejects_a_bad_name_or_path() {
        let cfg = InputSelectConfig::new("/helpers/mode", "  ", options());
        assert!(matches!(cfg.validate(), Err(HelpersError::InvalidName(_))));
        let cfg = InputSelectConfig::new("helpers/mode", "Mode", options());
        assert!(matches!(
            cfg.validate(),
            Err(HelpersError::InvalidPath { .. })
        ));
    }

    /// Sink of every option handed to the emit closure, in the order it was emitted.
    type Recorded = Arc<Mutex<Vec<String>>>;

    /// Returns a fresh sink together with an emit closure that appends to it.
    fn recorder() -> (Recorded, impl Fn(&InputSelectState) -> SdkResult<()>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        (seen, move |state: &InputSelectState| {
            sink.lock().push(state.option.clone());
            Ok(())
        })
    }

    #[test]
    fn apply_reports_the_target_and_whether_it_changed() {
        let list = options();
        let select_home = InputSelectRequest {
            action: SelectAction::Select,
            option: Some("home".to_owned()),
        };
        assert_eq!(
            apply(&list, "home", &select_home).unwrap(),
            ("home".to_owned(), false),
            "selecting the option already held must report no change"
        );

        let next = InputSelectRequest {
            action: SelectAction::Next,
            option: None,
        };
        assert_eq!(
            apply(&list, "home", &next).unwrap(),
            ("away".to_owned(), true)
        );
    }

    #[test]
    fn apply_rejects_an_unknown_option_without_producing_a_target() {
        let list = options();
        let bad = InputSelectRequest {
            action: SelectAction::Select,
            option: Some("party".to_owned()),
        };
        assert!(matches!(
            apply(&list, "home", &bad),
            Err(HelpersError::UnknownOption(_))
        ));
        let missing = InputSelectRequest {
            action: SelectAction::Select,
            option: None,
        };
        assert!(matches!(
            apply(&list, "home", &missing),
            Err(HelpersError::MissingValue(_))
        ));
    }

    #[test]
    fn apply_locked_stores_the_target_and_emits_it_once() {
        let list = options();
        let current = Mutex::new("home".to_owned());
        let (seen, emit) = recorder();

        let state = apply_locked(
            &current,
            &list,
            &InputSelectRequest {
                action: SelectAction::Next,
                option: None,
            },
            emit,
        )
        .unwrap();

        assert_eq!(state.option, "away");
        assert_eq!(
            state.options, list,
            "the retained state carries the allowlist"
        );
        assert_eq!(*current.lock(), "away", "the target must be stored");
        assert_eq!(*seen.lock(), vec!["away".to_owned()]);
    }

    #[test]
    fn apply_locked_emits_nothing_when_the_option_does_not_change() {
        let list = options();
        let current = Mutex::new("home".to_owned());
        let (seen, emit) = recorder();

        let state = apply_locked(
            &current,
            &list,
            &InputSelectRequest {
                action: SelectAction::Select,
                option: Some("home".to_owned()),
            },
            emit,
        )
        .unwrap();

        assert_eq!(state.option, "home");
        assert_eq!(*current.lock(), "home");
        assert!(seen.lock().is_empty(), "a no-op must emit nothing");
    }

    #[test]
    fn apply_locked_rejects_a_select_without_mutating_or_emitting() {
        let list = options();
        let current = Mutex::new("home".to_owned());
        let (seen, emit) = recorder();

        let result = apply_locked(
            &current,
            &list,
            &InputSelectRequest {
                action: SelectAction::Select,
                option: Some("party".to_owned()),
            },
            emit,
        );

        assert_eq!(result.unwrap_err().error_code(), "unknown_option");
        assert_eq!(*current.lock(), "home", "a rejected select must not mutate");
        assert!(seen.lock().is_empty(), "a rejected select must not emit");
    }

    #[test]
    fn apply_locked_leaves_the_option_untouched_when_the_emit_fails() {
        let list = options();
        let current = Mutex::new("home".to_owned());

        let result = apply_locked(
            &current,
            &list,
            &InputSelectRequest {
                action: SelectAction::Next,
                option: None,
            },
            |_state| Err(SdkError::handler("emit_failed", "bus refused the Fact")),
        );

        assert!(result.is_err());
        assert_eq!(
            *current.lock(),
            "home",
            "a refused emit must not store the target: the retained Fact and the option stay in step"
        );

        // The caller retries and the allowlist advances exactly once.
        let (seen, emit) = recorder();
        let state = apply_locked(
            &current,
            &list,
            &InputSelectRequest {
                action: SelectAction::Next,
                option: None,
            },
            emit,
        )
        .unwrap();
        assert_eq!(state.option, "away", "a retry advances exactly one step");
        assert_eq!(*current.lock(), "away");
        assert_eq!(*seen.lock(), vec!["away".to_owned()]);
    }

    #[test]
    fn apply_locked_is_atomic_so_concurrent_nexts_advance_one_step_each() {
        // Against a split read-modify-write two concurrent `next` Requests both read the same
        // option and both store the same target: the recorded Facts would repeat a value.
        let list = options();
        let current = Arc::new(Mutex::new("home".to_owned()));
        let emitted = Arc::new(Mutex::new(Vec::new()));
        let payload = InputSelectRequest {
            action: SelectAction::Next,
            option: None,
        };

        let mut workers = Vec::new();
        for _ in 0..6 {
            let current = Arc::clone(&current);
            let emitted = Arc::clone(&emitted);
            let list = list.clone();
            let payload = payload.clone();
            workers.push(std::thread::spawn(move || {
                for _ in 0..20 {
                    let sink = Arc::clone(&emitted);
                    apply_locked(
                        &current,
                        &list,
                        &payload,
                        move |state: &InputSelectState| {
                            sink.lock().push(state.option.clone());
                            Ok(())
                        },
                    )
                    .unwrap();
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }

        // 120 steps over a 3-option allowlist lands back on the first option.
        assert_eq!(*current.lock(), "home");
        let expected: Vec<String> = (0..120)
            .map(|step| list[(step + 1) % list.len()].clone())
            .collect();
        assert_eq!(
            *emitted.lock(),
            expected,
            "each Fact must carry the option stored in its own critical section"
        );
    }
}
