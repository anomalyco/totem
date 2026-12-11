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
//! - The engine applies Requests in order. Only a successful save and publication
//!   commit the new value, so a retry applies a refused step exactly once.

use std::sync::Arc;

use serde_json::{json, Value};
use totem_adapter_sdk::schemas as sdk_schemas;
use totem_adapter_sdk::{
    AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext, SdkResult,
};

use crate::error::HelpersResult;
use crate::store::{Helper, HelperStore};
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

async fn commit_write(
    state: &Helper<bool>,
    write: Write,
    emit: impl FnOnce(bool) -> SdkResult<()> + Send + 'static,
) -> SdkResult<bool> {
    state
        .change(
            move |on, kept| {
                let latest = restored(kept).unwrap_or(*on);
                let (next, changed) = apply_request(
                    latest,
                    match write {
                        Write::Set(value) => value,
                        Write::Toggle => !latest,
                    },
                );
                let changed = changed || *on != next;
                *on = next;
                Ok((next, changed.then(|| state_payload(next))))
            },
            move |on| emit(*on),
        )
        .await
}

async fn handle_write(
    req: RequestContext<()>,
    state: Arc<Helper<bool>>,
    write: Write,
) -> SdkResult<HandlerResponse> {
    let on = commit_write(&state, write, move |on| {
        req.emit_fact_caused_by(schemas::helper_boolean(), state_payload(on))?;
        req.emit_fact_caused_by(sdk_schemas::switch(), state_payload(on))?;
        Ok(())
    })
    .await?;
    Ok(HandlerResponse::json(state_payload(on)))
}

fn restored(kept: Option<&Value>) -> Option<bool> {
    kept?.get("on")?.as_bool()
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
    let state = store.helper(&cfg.path, restored(store.saved(&cfg.path).as_ref()).unwrap_or(cfg.initial));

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
                state
                    .update(move |on, _| {
                        thing.emit(schemas::helper_boolean(), state_payload(*on))?;
                        thing.emit(sdk_schemas::switch(), state_payload(*on))?;
                        Ok(())
                    })
                    .await
            }
        });

    // The `switch@1` handler deliberately parses into this crate's strict `InputBooleanState`
    // rather than the SDK's `SwitchState`: both are `{ "on": bool }`, but only ours rejects
    // unknown fields, so a typo in a `switch@1` Request can never be silently ignored.
    let mut builder = builder;
    for schema in [sdk_schemas::switch(), schemas::helper_boolean()] {
        let state = state.clone();
        builder = builder.on_request::<schemas::InputBooleanState, _, _>(
            &cfg.path,
            schema,
            move |req, payload| handle_write(req, state.clone(), Write::Set(payload.on)),
        )?;
    }

    // `switch.toggle.request@1`: the flip is decided by the engine, so toggles arriving together
    // each flip the switch once.
    builder.on_request::<schemas::SwitchToggleRequest, _, _>(
        &cfg.path,
        schemas::switch_toggle_request(),
        move |req, _| handle_write(req, state.clone(), Write::Toggle),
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
        assert!(
            !restored(store.saved(&porch.path).as_ref()).unwrap_or(porch.initial),
            "nothing kept: its setting"
        );
        store.save("/helpers/porch-light", state_payload(true));
        assert!(restored(store.saved(&porch.path).as_ref()).unwrap_or(porch.initial));
        store.save("/helpers/porch-light", json!({ "on": "yes" }));
        assert!(
            !restored(store.saved(&porch.path).as_ref()).unwrap_or(porch.initial),
            "a kept value of the wrong shape is ignored"
        );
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

    #[tokio::test]
    async fn repeated_writes_stay_quiet_and_refused_mirrors_can_retry() {
        let state = Arc::new(HelperStore::in_memory()).helper("switch", false);
        let err = commit_write(&state, Write::Set(true), |_| {
            Err(totem_adapter_sdk::SdkError::handler("rate_limited", "bus refused the Fact"))
        })
        .await
        .unwrap_err();
        assert_eq!(err.error_code(), "rate_limited");
        assert!(!state.current().await);
        let (sent, seen) = std::sync::mpsc::sync_channel(1);
        assert!(commit_write(&state, Write::Set(true), move |on| {
            sent.try_send(on).unwrap();
            Ok(())
        })
        .await
        .unwrap());
        assert_eq!(seen.try_iter().collect::<Vec<_>>(), [true]);
        assert!(commit_write(&state, Write::Set(true), |_| panic!("no-op emitted")).await.unwrap());
        assert!(state.current().await);
    }

    #[tokio::test]
    async fn concurrent_writes_never_publish_out_of_order() {
        let state = Arc::new(HelperStore::in_memory()).helper("switch", false);
        let seen = crate::store::race(400, |n, sent| {
            let state = state.clone();
            async move {
                commit_write(&state, Write::Set(n % 2 == 0), move |on| {
                    sent.try_send(on).unwrap();
                    Ok(())
                })
                .await
                .unwrap();
            }
        })
        .await;
        assert_eq!(seen.first(), Some(&true));
        assert!(seen.windows(2).all(|pair| pair[0] != pair[1]));
        assert_eq!(seen.last(), Some(&state.current().await));
    }
}
