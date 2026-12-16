//! Thin imperative shell around the pure Adaptive Lighting reducer.
//!
//! Everything here is host work: subscriptions, the single-owner loop, path resolution, Request
//! submission and the zone status Facts. No decision about *what* to command lives in this file;
//! it only performs the effects [`AdaptiveLightingReducer::step`] returns.
//!
//! The adapter is bus-native: it opens no socket and declares
//! `EgressRule::None`. It observes `sun@1`, `clock.tick@1`, `switch@1`, `brightness@1` and
//! `color_temp@1`, and writes only under its own owned prefix plus `brightness@1` /
//! `color_temp@1` Requests to the configured light paths.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use wrath_adapter_sdk::layout::{HomeLayout, LAYOUT_PATH, LAYOUT_SCHEMA};
use wrath_adapter_sdk::schemas as sdk_schemas;
use wrath_adapter_sdk::wrath_core::{
    AdapterContext, DeliveryClass, Event, EventKind, GrantTarget, Path, PathGlob, PrincipalSession,
    RouteFilter, SchemaName, SchemaPattern, ThingId,
};
use wrath_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};

use crate::config::AdaptiveLightingConfig;
use crate::reducer::{
    input_from_fact, validate_command, ActuationSchema, AdaptiveLightingCommand,
    AdaptiveLightingEffect, AdaptiveLightingInput, AdaptiveLightingReducer, AdaptiveLightingState,
};
use crate::schemas;
use crate::selection::{self, Mounts};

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

    let dynamic = config.zones.iter().any(|zone| !zone.rooms.is_empty());
    if dynamic {
        builder = builder.allow_receive(
            LAYOUT_PATH,
            SchemaPattern::Exact(SchemaName::parse(LAYOUT_SCHEMA)?),
        )?;
    }
    let explicit = config
        .zones
        .iter()
        .flat_map(|z| z.lights.iter().map(|l| l.path.as_str()));
    for path in explicit.chain(dynamic.then_some(config.light_glob.as_str())) {
        builder = builder.allow_receive(path, SchemaPattern::Exact(sdk_schemas::switch()))?;
        for schema in [sdk_schemas::brightness(), sdk_schemas::color_temp()] {
            builder = builder
                .allow_receive(path, SchemaPattern::Exact(schema.clone()))?
                .allow_request(path, SchemaPattern::Exact(schema))?;
        }
    }

    // A fresh inbox on each supervised start. Request handlers never touch the reducer.
    let (publish, inbox) = watch::channel::<Option<mpsc::Sender<Command>>>(None);
    builder = builder.on_request_json(
        format!("{}/**", config.owned_prefix.trim_end_matches('/')),
        SchemaPattern::Exact(schemas::request()),
        move |request: RequestContext<()>| {
            let sender = inbox.borrow().clone();
            async move {
                let offline =
                    || SdkError::handler("unavailable", "Adaptive lighting is not running.");
                let (reply, answer) = oneshot::channel();
                sender
                    .ok_or_else(offline)?
                    .send(Command {
                        event: request.event,
                        reply,
                    })
                    .await
                    .map_err(|_| offline())?;
                answer.await.map_err(|_| offline())?
            }
        },
    )?;
    builder = builder.on_run(move |runtime| {
        let (sender, commands) = mpsc::channel(32);
        publish.send_replace(Some(sender));
        run(runtime, config.clone(), dynamic, commands)
    });
    Ok(Arc::new(builder.build()?))
}

struct Command {
    event: Event,
    reply: oneshot::Sender<SdkResult<HandlerResponse>>,
}

struct Shell {
    runtime: AdapterRuntime,
    reducer: AdaptiveLightingReducer,
    state: AdaptiveLightingState,
    mounts: Mounts,
    pending: VecDeque<LightRequest>,
    busy: BTreeSet<String>,
    requests: JoinSet<String>,
}

struct LightRequest {
    path: String,
    mount: Option<ThingId>,
    schema: ActuationSchema,
    payload: Value,
    reason: crate::reducer::AdaptReason,
}

fn session(context: &AdapterContext) -> SdkResult<PrincipalSession> {
    let token = context.mint_stream_token(
        GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Any,
        30,
    )?;
    Ok(context.open_session(&token)?)
}

async fn run(
    runtime: AdapterRuntime,
    mut config: AdaptiveLightingConfig,
    dynamic: bool,
    mut commands: mpsc::Receiver<Command>,
) -> SdkResult<()> {
    let observe = |glob: &str, schema| {
        runtime.subscribe_observer(
            glob,
            SchemaPattern::Exact(schema),
            DeliveryClass::Latest {
                capacity: OBSERVER_CAPACITY,
            },
        )
    };
    let sun = observe(&config.sun_glob, sdk_schemas::sun())?;
    let clock = observe(&config.clock_glob, sdk_schemas::clock_tick())?;
    // Receive grants already cover the union of explicit paths and the room glob.
    // One observer per schema delivers each fact once, including overlapping paths.
    let light_paths = PathGlob::any();
    let switches = observe(light_paths.as_str(), sdk_schemas::switch())?;
    let brightness = observe(light_paths.as_str(), sdk_schemas::brightness())?;
    let warmth = observe(light_paths.as_str(), sdk_schemas::color_temp())?;
    let layouts = dynamic
        .then(|| observe(LAYOUT_PATH, SchemaName::parse(LAYOUT_SCHEMA)?))
        .transpose()?;
    let glob = PathGlob::new(&config.light_glob)?;
    let mut shutdown = runtime.shutdown();
    let mut shell = Shell {
        runtime,
        reducer: AdaptiveLightingReducer::new(config.clone()),
        state: AdaptiveLightingState::default(),
        mounts: Mounts::new(),
        pending: VecDeque::new(),
        busy: BTreeSet::new(),
        requests: JoinSet::new(),
    };
    let mut layout = HomeLayout::default();
    if let Some(sub) = &layouts {
        if let Some(fact) = sub.try_recv() {
            layout = serde_json::from_value(fact.event.payload)?;
        }
        selection::bind_rooms(&mut config, &layout);
        shell.refresh(&config, &layout, &glob)?;
    }
    shell.step(AdaptiveLightingInput::Init, None);
    // A silent mount or rename need not publish a Fact. Reconcile those too,
    // even in a home with no clock schedule.
    let mut rescan = tokio::time::interval(Duration::from_secs(3));
    rescan.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    rescan.reset();
    loop {
        let delivery = tokio::select! {
            _ = shutdown.changed() => break,
            Some(result) = shell.requests.join_next(), if !shell.requests.is_empty() => {
                let path = result.map_err(|error| SdkError::Protocol(error.to_string()))?;
                shell.busy.remove(&path);
                shell.dispatch_ready();
                continue;
            }
            Some(cmd) = commands.recv() => {
                let _ = cmd.reply.send(shell.command(&cmd.event));
                continue;
            }
            _ = rescan.tick(), if dynamic => {
                if shell.refresh(&config, &layout, &glob)? {
                    shell.step(AdaptiveLightingInput::Tick, None);
                }
                continue;
            }
            d = async { layouts.as_ref()?.recv().await }, if dynamic => d,
            d = sun.recv() => d,
            d = clock.recv() => d,
            d = switches.recv() => d,
            d = brightness.recv() => d,
            d = warmth.recv() => d,
        };
        let Some(delivery) = delivery else { break };
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
        let event = delivery.event;
        if event.kind != EventKind::Fact {
            continue;
        }
        let path = event.path.as_str();
        if event.schema.as_str() == LAYOUT_SCHEMA {
            layout = serde_json::from_value(event.payload.clone())?;
            selection::bind_rooms(&mut config, &layout);
            shell.refresh(&config, &layout, &glob)?;
            shell.step(AdaptiveLightingInput::Tick, Some(&event));
            continue;
        }
        let Some(input) = input_from_fact(event.schema.as_str(), path, &event.payload) else {
            continue;
        };
        if dynamic {
            if matches!(
                input,
                AdaptiveLightingInput::Sun(_) | AdaptiveLightingInput::Tick
            ) || matches!(input, AdaptiveLightingInput::Switch { .. })
                && !shell.state.lights.contains_key(path)
            {
                shell.refresh(&config, &layout, &glob)?;
            }
            if !matches!(
                input,
                AdaptiveLightingInput::Sun(_) | AdaptiveLightingInput::Tick
            ) && (!shell.state.lights.contains_key(path)
                || shell
                    .mounts
                    .get(path)
                    .is_some_and(|id| *id != event.thing_id))
            {
                continue;
            }
        }
        shell.step(input, Some(&event));
    }
    Ok(())
}

impl Shell {
    fn refresh(
        &mut self,
        config: &AdaptiveLightingConfig,
        layout: &HomeLayout,
        glob: &PathGlob,
    ) -> SdkResult<bool> {
        let records = session(self.runtime.ctx())?.list_paths()?;
        let (selected, mounts) = selection::select(config, layout, records, glob);
        if mounts == self.mounts && self.reducer.config() == &selected {
            return Ok(false);
        }
        selection::reconcile(&mut self.state, &self.mounts, &mounts, &selected);
        self.reducer = AdaptiveLightingReducer::new(selected);
        self.mounts = mounts;
        // A light moved into a room may already be on. Read its retained switch
        // by exact Thing, never infer power from a brightness or warmth value.
        let added: Vec<_> = self
            .mounts
            .iter()
            .filter(|(path, _)| !self.state.lights.contains_key(*path))
            .map(|(path, id)| (path.clone(), *id))
            .collect();
        for (path, id) in added {
            let sub = self.runtime.ctx().subscribe_observer(
                RouteFilter::new(
                    GrantTarget::Thing(id),
                    SchemaPattern::Exact(sdk_schemas::switch()),
                ),
                DeliveryClass::Latest { capacity: 1 },
            );
            if let Some(d) = sub.try_recv() {
                if let Some(input) =
                    input_from_fact(d.event.schema.as_str(), &path, &d.event.payload)
                {
                    self.step(input, Some(&d.event));
                }
            }
        }
        Ok(true)
    }

    fn command(&mut self, event: &Event) -> SdkResult<HandlerResponse> {
        let command: AdaptiveLightingCommand = serde_json::from_value(event.payload.clone())
            .map_err(|error| {
                SdkError::handler(
                    "invalid_payload",
                    format!("invalid adaptive_lighting.request@1: {error}"),
                )
            })?;
        validate_command(self.reducer.config(), &command)
            .map_err(|error| SdkError::handler("invalid_command", error.to_string()))?;
        self.step(AdaptiveLightingInput::Command(command), Some(event));
        Ok(HandlerResponse::json(json!({
            "ok":true, "sleep_mode":self.state.sleep_mode,
            "zones":self.state.last_status.values().collect::<Vec<_>>(),
        })))
    }

    fn step(&mut self, input: AdaptiveLightingInput, parent: Option<&Event>) {
        let (next, effects) = self.reducer.step(&self.state, input);
        self.state = next;
        self.apply(effects, parent);
    }

    fn apply(&mut self, effects: Vec<AdaptiveLightingEffect>, parent: Option<&Event>) {
        let runtime = &self.runtime;
        for effect in effects {
            match effect {
                AdaptiveLightingEffect::ZoneStatus { zone, status } => {
                    let path = self.reducer.config().zone_path(&zone);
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
                    // A newer target supersedes a queued value for the same channel.
                    self.pending
                        .retain(|r| r.path != path || r.schema != schema);
                    self.pending.push_back(LightRequest {
                        mount: self.mounts.get(&path).copied(),
                        path,
                        schema,
                        payload,
                        reason,
                    });
                }
            }
        }
        self.dispatch_ready();
    }

    fn dispatch_ready(&mut self) {
        // Keep reducer order for each lamp across steps. Other lamps can proceed
        // while the owner of this one is still answering its previous request.
        while self.requests.len() < MAX_IN_FLIGHT_REQUESTS {
            let Some(index) = self
                .pending
                .iter()
                .position(|r| !self.busy.contains(&r.path))
            else {
                break;
            };
            let Some(request) = self.pending.remove(index) else {
                break;
            };
            let LightRequest {
                path,
                mount,
                schema,
                payload,
                reason,
            } = request;
            let Some(light) = self.state.lights.get(&path) else {
                continue;
            };
            if light.on != Some(true)
                || light.manually_overridden
                || !self.state.zones[&light.zone].enabled
                || self.mounts.get(&path).copied() != mount
            {
                continue;
            }
            let Ok(parsed) = Path::new(&path) else {
                continue;
            };
            let Some(id) = session(self.runtime.ctx())
                .ok()
                .and_then(|s| s.resolve_path(&parsed))
            else {
                continue;
            };
            if mount.is_some_and(|expected| expected != id) {
                continue;
            }
            let Ok(schema_name) = SchemaName::parse(schema.tag()) else {
                continue;
            };
            let runtime = self.runtime.clone();
            let event = Event::request(
                id,
                parsed,
                schema_name,
                payload,
                self.reducer.config().command_deadline_ms,
                runtime.principal().clone(),
                runtime.ctx().manifest().principal_kind.origin(),
            );
            self.busy.insert(path.clone());
            self.requests.spawn(async move {
                if let Err(error) = runtime.ctx().request(event).await {
                    tracing::debug!(path = %path, error = %error, ?reason, "light Request was not accepted");
                }
                path
            });
        }
    }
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
        use wrath_adapter_sdk::wrath_core::{Adapter, EgressRule, SandboxCapability};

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
