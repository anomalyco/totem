//! Thin imperative shell around the pure Adaptive Lighting reducer.
//!
//! Everything here is host work: subscriptions, the shared state cell, path resolution, Request
//! submission and the zone status Facts. No decision about *what* to command lives in this file;
//! it only performs the effects [`AdaptiveLightingReducer::step`] returns.
//!
//! The adapter is bus-native: it opens no socket, reads no clock and declares
//! `EgressRule::None`. It observes `sun@1`, `clock.tick@1`, `switch@1`, `brightness@1` and
//! `color_temp@1`, and writes only under its own owned prefix plus `brightness@1` /
//! `color_temp@1` Requests to the configured light paths.

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use totem_adapter_sdk::schemas as sdk_schemas;
use totem_adapter_sdk::totem_core::{
    AdapterContext, DeliveryClass, Event, EventKind, GrantTarget, Path, PathGlob, SchemaName,
    SchemaPattern, Subscription, ThingId,
};
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};

use crate::config::{AdaptiveLightingConfig, ConfigError};
use crate::reducer::{
    input_from_fact, validate_command, ActuationSchema, AdaptiveLightingCommand,
    AdaptiveLightingEffect, AdaptiveLightingInput, AdaptiveLightingReducer, AdaptiveLightingState,
};
use crate::schemas;

/// Bounded queue depth of every observer route.
const OBSERVER_CAPACITY: usize = 256;

/// Bounded number of light Requests this adapter may have in flight.
const MAX_IN_FLIGHT_REQUESTS: usize = 32;

/// A public builder for the clean-room Circadian Adaptive Lighting adapter.
#[derive(Debug, Clone)]
pub struct AdaptiveLightingAdapter {
    config: AdaptiveLightingConfig,
}

impl AdaptiveLightingAdapter {
    /// Creates an adapter for `config`.
    ///
    /// The configuration is validated by [`Self::build`], not here.
    pub fn new(config: AdaptiveLightingConfig) -> Self {
        Self { config }
    }

    /// Returns the configuration this adapter will use.
    pub fn config(&self) -> &AdaptiveLightingConfig {
        &self.config
    }

    /// Builds the runnable [`AdapterApp`].
    ///
    /// # Errors
    ///
    /// [`SdkError`] when the configuration is invalid or the SDK rejects a mount, grant or
    /// route.
    pub fn build(&self) -> SdkResult<Arc<AdapterApp>> {
        build_adapter(self.config.clone())
    }
}

/// Builds the clean-room Circadian Adaptive Lighting adapter for `config`.
///
/// # Errors
///
/// [`SdkError`] when the configuration is invalid or the SDK rejects a mount, grant or route.
pub fn build_adapter(config: AdaptiveLightingConfig) -> SdkResult<Arc<AdapterApp>> {
    config.validate().map_err(|error| {
        SdkError::Protocol(format!("invalid adaptive lighting config: {error}"))
    })?;

    let shell = Arc::new(Shell::new(config.clone()));
    let mut builder = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .egress_none()
        .register_schemas(schemas::all_schemas())
        .register_schemas([
            sdk_schemas::switch_schema(),
            sdk_schemas::brightness_schema(),
            sdk_schemas::color_temp_schema(),
            sdk_schemas::sun_schema(),
        ]);

    for zone in &config.zones {
        builder = builder.mount_thing(
            config.zone_path(&zone.name),
            vec![schemas::zone()],
            vec![schemas::request()],
        )?;
    }

    builder = builder
        .allow_receive(&config.sun_glob, SchemaPattern::Exact(sdk_schemas::sun()))?
        .allow_receive(
            &config.clock_glob,
            SchemaPattern::Exact(sdk_schemas::clock_tick()),
        )?;

    for zone in &config.zones {
        for light in &zone.lights {
            builder = builder
                .allow_receive(&light.path, SchemaPattern::Exact(sdk_schemas::switch()))?
                .allow_receive(&light.path, SchemaPattern::Exact(sdk_schemas::brightness()))?
                .allow_receive(&light.path, SchemaPattern::Exact(sdk_schemas::color_temp()))?
                .allow_request(&light.path, SchemaPattern::Exact(sdk_schemas::brightness()))?
                .allow_request(&light.path, SchemaPattern::Exact(sdk_schemas::color_temp()))?;
        }
    }

    let command_shell = Arc::clone(&shell);
    builder = builder.on_request_json(
        format!("{}/**", config.owned_prefix.trim_end_matches('/')),
        SchemaPattern::Exact(schemas::request()),
        move |request: RequestContext<()>| {
            let shell = Arc::clone(&command_shell);
            async move { handle_command(request, shell).await }
        },
    )?;

    let init_shell = Arc::clone(&shell);
    builder = builder.on_init(move |runtime: AdapterRuntime| {
        let shell = Arc::clone(&init_shell);
        async move { start(runtime, shell).await }
    });

    Ok(Arc::new(builder.build()?))
}

/// Host-owned state shared by every observer and the command handler.
struct Shell {
    config: AdaptiveLightingConfig,
    reducer: AdaptiveLightingReducer,
    state: Mutex<AdaptiveLightingState>,
    resolved: RwLock<BTreeMap<String, ThingId>>,
    request_permits: Semaphore,
}

impl Shell {
    fn new(config: AdaptiveLightingConfig) -> Self {
        Self {
            reducer: AdaptiveLightingReducer::new(config.clone()),
            config,
            state: Mutex::new(AdaptiveLightingState::default()),
            resolved: RwLock::new(BTreeMap::new()),
            request_permits: Semaphore::new(MAX_IN_FLIGHT_REQUESTS),
        }
    }
}

/// Subscribes every observer and publishes the initial zone statuses.
async fn start(runtime: AdapterRuntime, shell: Arc<Shell>) -> SdkResult<()> {
    let subscriptions = [
        (sdk_schemas::sun(), shell.config.sun_glob.clone()),
        (sdk_schemas::clock_tick(), shell.config.clock_glob.clone()),
        (sdk_schemas::switch(), shell.config.light_glob.clone()),
        (sdk_schemas::brightness(), shell.config.light_glob.clone()),
        (sdk_schemas::color_temp(), shell.config.light_glob.clone()),
    ];

    for (schema, glob) in subscriptions {
        let subscription = runtime.subscribe_observer(
            &glob,
            SchemaPattern::Exact(schema.clone()),
            DeliveryClass::Latest {
                capacity: OBSERVER_CAPACITY,
            },
        )?;
        tokio::spawn(run_observer(
            runtime.clone(),
            Arc::clone(&shell),
            schema,
            subscription,
        ));
    }

    let effects = {
        let mut state = shell.state.lock();
        let (next, effects) = shell.reducer.step(&state, AdaptiveLightingInput::Init);
        *state = next;
        effects
    };
    apply_effects(&runtime, &shell, effects, None).await;
    Ok(())
}

/// One observer loop. It stops on adapter shutdown or when the route closes.
async fn run_observer(
    runtime: AdapterRuntime,
    shell: Arc<Shell>,
    schema: SchemaName,
    subscription: Subscription,
) {
    let mut shutdown = runtime.shutdown();
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                let _ = changed;
                break;
            }
            delivery = subscription.recv() => {
                let Some(delivery) = delivery else {
                    break;
                };
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
                if delivery.event.kind != EventKind::Fact {
                    continue;
                }
                let Some(input) = input_from_fact(
                    schema.as_str(),
                    delivery.event.path.as_str(),
                    &delivery.event.payload,
                ) else {
                    continue;
                };
                let effects = {
                    let mut state = shell.state.lock();
                    let (next, effects) = shell.reducer.step(&state, input);
                    *state = next;
                    effects
                };
                apply_effects(&runtime, &shell, effects, Some(&delivery.event)).await;
            }
        }
    }
}

/// Performs every effect the pure reducer planned.
async fn apply_effects(
    runtime: &AdapterRuntime,
    shell: &Arc<Shell>,
    effects: Vec<AdaptiveLightingEffect>,
    parent: Option<&Event>,
) {
    for effect in effects {
        match effect {
            AdaptiveLightingEffect::ZoneStatus { zone, status } => {
                let path = shell.config.zone_path(&zone);
                let Some(thing) = runtime.thing(&path) else {
                    tracing::warn!(zone = %zone, path = %path, "The adaptive lighting zone is not set up in the hub, so its status is not shown");
                    continue;
                };
                let payload = match serde_json::to_value(&status) {
                    Ok(payload) => payload,
                    Err(error) => {
                        tracing::warn!(zone = %zone, error = %error, "zone status does not serialize");
                        continue;
                    }
                };
                let schema = schemas::zone();
                let result = match parent {
                    Some(parent) => thing.emit_caused_by(parent, schema, payload),
                    None => thing.emit(schema, payload),
                };
                if let Err(error) = result {
                    tracing::warn!(zone = %zone, error = %error, "Could not publish the adaptive lighting zone's status");
                }
            }
            AdaptiveLightingEffect::Request {
                path,
                schema,
                payload,
                reason,
            } => {
                dispatch_request(runtime, shell, path, schema, payload, reason);
            }
        }
    }
}

/// Spawns one light Request so a slow light never blocks the observer loop.
fn dispatch_request(
    runtime: &AdapterRuntime,
    shell: &Arc<Shell>,
    path: String,
    schema: ActuationSchema,
    payload: Value,
    reason: crate::reducer::AdaptReason,
) {
    let context = runtime.ctx().clone();
    let principal = runtime.principal().clone();
    let origin = context.manifest().principal_kind.origin();
    let deadline_ms = shell.config.command_deadline_ms;
    let shell = Arc::clone(shell);
    tokio::spawn(async move {
        let Some(thing_id) = resolve_target(&context, &shell, &path) else {
            tracing::debug!(path = %path, ?reason, "light path is not mounted; Request skipped");
            return;
        };
        let Ok(parsed) = Path::new(&path) else {
            return;
        };
        let Ok(schema_name) = SchemaName::parse(schema.tag()) else {
            return;
        };
        let event = Event::request(
            thing_id,
            parsed,
            schema_name,
            payload,
            deadline_ms,
            principal,
            origin,
        );
        let Ok(permit) = shell.request_permits.acquire().await else {
            return;
        };
        if let Err(error) = context.request(event).await {
            // A replaced Thing gets a new identity; forget the cached one so the next attempt
            // resolves the path again instead of replaying a dead id forever.
            shell.resolved.write().remove(&path);
            tracing::debug!(path = %path, error = %error, ?reason, "light Request was not accepted");
        }
        drop(permit);
    });
}

/// Resolves a light path through one capability-checked session and caches the identity.
fn resolve_target(context: &AdapterContext, shell: &Shell, path: &str) -> Option<ThingId> {
    if let Some(thing_id) = shell.resolved.read().get(path) {
        return Some(*thing_id);
    }
    let parsed = Path::new(path).ok()?;
    let token = context
        .mint_stream_token(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            30,
        )
        .ok()?;
    let session = context.open_session(&token).ok()?;
    let thing_id = session.resolve_path(&parsed)?;
    shell.resolved.write().insert(path.to_owned(), thing_id);
    Some(thing_id)
}

/// Handles one `adaptive_lighting.request@1`.
async fn handle_command(
    request: RequestContext<()>,
    shell: Arc<Shell>,
) -> SdkResult<HandlerResponse> {
    let command: AdaptiveLightingCommand = serde_json::from_value(request.payload().clone())
        .map_err(|error| {
            SdkError::handler(
                "invalid_payload",
                format!("invalid adaptive_lighting.request@1: {error}"),
            )
        })?;
    validate_command(&shell.config, &command)
        .map_err(|error: ConfigError| SdkError::handler("invalid_command", error.to_string()))?;

    let effects = {
        let mut state = shell.state.lock();
        let (next, effects) = shell
            .reducer
            .step(&state, AdaptiveLightingInput::Command(command));
        *state = next;
        effects
    };
    apply_effects(&request.runtime, &shell, effects, Some(&request.event)).await;

    let summary = {
        let state = shell.state.lock();
        let zones: Vec<Value> = state
            .last_status
            .values()
            .map(|status| serde_json::to_value(status).unwrap_or(Value::Null))
            .collect();
        json!({
            "ok": true,
            "sleep_mode": state.sleep_mode,
            "zones": zones,
        })
    };
    Ok(HandlerResponse::json(summary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LightConfig, ZoneConfig};

    fn config() -> AdaptiveLightingConfig {
        AdaptiveLightingConfig::new("/adaptive").with_zone(ZoneConfig::new(
            "living",
            vec![LightConfig::new("/lights/lamp")],
        ))
    }

    #[test]
    fn the_adapter_builds_with_zero_egress_and_no_secret() {
        use totem_adapter_sdk::totem_core::{Adapter, EgressRule, SandboxCapability};

        let adapter = build_adapter(config()).expect("adapter builds");
        let manifest = adapter.manifest();
        assert_eq!(manifest.name, "adaptive_lighting");
        assert!(manifest
            .sandbox
            .contains(&SandboxCapability::Egress(EgressRule::None)));
        assert!(!manifest
            .sandbox
            .iter()
            .any(|capability| matches!(capability, SandboxCapability::Secret(_))));
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|schema| schema.as_str() == "adaptive_lighting.zone@1"));
    }

    #[test]
    fn an_invalid_configuration_is_rejected_before_building() {
        match build_adapter(AdaptiveLightingConfig::new("/adaptive")) {
            Ok(_) => panic!("a configuration with no zones must be rejected"),
            Err(err) => assert!(err.to_string().contains("at least one zone"), "{err}"),
        }
    }
}
