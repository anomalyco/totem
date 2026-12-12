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
//! - The engine applies Requests in order. Only a successful save and publication
//!   commit the new value, so a retry applies a refused step exactly once.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{json, Value};
use totem_adapter_sdk::{
    AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};

use crate::config::{parse_path, validate_name, MAX_SELECT_OPTIONS};
use crate::error::{HelpersError, HelpersResult};
use crate::schemas::{self, InputSelectRequest, InputSelectState, SelectAction};
use crate::names;
use crate::store::{Helper, HelperStore};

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

async fn select(
    current: &Helper<String>,
    options: Arc<Vec<String>>,
    payload: InputSelectRequest,
    emit: impl FnOnce(&InputSelectState) -> SdkResult<()> + Send + 'static,
) -> SdkResult<InputSelectState> {
    current
        .change(
            move |option, kept| {
                let latest = saved_option(&options, kept);
                let (target, changed) = apply(&options, latest.as_ref().unwrap_or(option), &payload)?;
                let changed = changed || *option != target;
                *option = target.clone();
                let saved = changed.then(|| json!({ "option": target }));
                Ok((InputSelectState { option: target, options: options.as_ref().clone() }, saved))
            },
            emit,
        )
        .await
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

fn saved_option(options: &[String], kept: Option<&Value>) -> Option<String> {
    let selected = kept?.get("option")?.as_str()?;
    options.iter().find(|v| *v == selected).cloned()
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
    let seed =
        match saved_option(&cfg.options, store.saved(&cfg.path).as_ref()).or_else(|| cfg.initial.clone()) {
            Some(option) => option,
            None => cfg.options.first().cloned().ok_or_else(|| {
                HelpersError::Config("an input select needs at least one option".to_owned())
            })?,
        };

    let options = Arc::new(cfg.options.clone());
    let current = store.helper(&cfg.path, seed);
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
            current
                .update(move |option, _| {
                    thing.emit_typed(&InputSelectState {
                        option: option.clone(),
                        options: options.as_ref().clone(),
                    })?;
                    Ok(())
                })
                .await
        }
    });

    let put_back_options = Arc::clone(&options);
    let put_back_current = Arc::clone(&current);
    let builder = builder.on_request::<InputSelectState, _, _>(
        &cfg.path,
        schemas::helper_select(),
        move |req: RequestContext<()>, kept: InputSelectState| {
            let options = Arc::clone(&put_back_options);
            let current = Arc::clone(&put_back_current);
            // The kept option is chosen as it would be asked for: only while it is still one of
            // this choice's own options, whatever list the scene saw.
            let request = InputSelectRequest {
                action: SelectAction::Select,
                option: Some(kept.option),
            };
            async move {
                let state = select(&current, options, request, move |state| {
                    req.emit_typed_fact_caused_by(state).map(|_| ())
                })
                .await?;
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
            async move {
                let state = select(&current, options, payload, move |state| {
                    req.emit_typed_fact_caused_by(state).map(|_| ())
                })
                .await?;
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
        assert_eq!(saved_option(&mode.options, store.saved(&mode.path).as_ref()), None);
        store.save("/helpers/mode", json!({ "option": "night" }));
        assert_eq!(saved_option(&mode.options, store.saved(&mode.path).as_ref()).as_deref(), Some("night"));
        let fewer = InputSelectConfig::new(
            "/helpers/mode",
            "Mode",
            vec!["home".to_owned(), "away".to_owned()],
        );
        assert_eq!(
            saved_option(&fewer.options, store.saved(&fewer.path).as_ref()),
            None,
            "an option since removed is not used"
        );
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

    #[tokio::test]
    async fn invalid_unchanged_and_refused_choices_do_not_advance() {
        let current = Arc::new(HelperStore::in_memory()).helper("select", "home".to_owned());
        let list = Arc::new(options());
        let choose =
            |option: &str| InputSelectRequest { action: SelectAction::Select, option: Some(option.into()) };
        let state =
            select(&current, list.clone(), choose("home"), |_| panic!("no-op emitted")).await.unwrap();
        assert_eq!(state.option, "home");
        let err = select(&current, list.clone(), choose("party"), |_| panic!("invalid choice emitted"))
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "unknown_option");
        let next = InputSelectRequest { action: SelectAction::Next, option: None };
        assert!(select(&current, list.clone(), next.clone(), |_| {
            Err(SdkError::handler("emit_failed", "bus refused the Fact"))
        })
        .await
        .is_err());
        assert_eq!(current.current().await, "home");
        let (sent, seen) = std::sync::mpsc::sync_channel(1);
        let state = select(&current, list, next, move |s| {
            sent.try_send(s.option.clone()).unwrap();
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(state.options, options());
        assert_eq!(state.option, "away");
        assert_eq!(current.current().await, state.option);
        assert_eq!(seen.try_iter().collect::<Vec<_>>(), ["away"]);
    }

    #[tokio::test]
    async fn concurrent_nexts_advance_one_step_each() {
        let current = Arc::new(HelperStore::in_memory()).helper("select", "home".to_owned());
        let list = Arc::new(options());
        let seen = crate::store::race(120, |_, sent| {
            let current = current.clone();
            let list = list.clone();
            async move {
                let next = InputSelectRequest { action: SelectAction::Next, option: None };
                select(&current, list, next, move |s| {
                    sent.try_send(s.option.clone()).unwrap();
                    Ok(())
                })
                .await
                .unwrap();
            }
        })
        .await;
        assert_eq!(current.current().await, "home");
        assert_eq!(seen, (1..=120).map(|i| list[i % list.len()].clone()).collect::<Vec<_>>());
    }
}
