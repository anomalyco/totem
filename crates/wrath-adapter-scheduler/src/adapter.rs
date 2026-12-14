//! Host-side shell for the pure schedule and waste engines.
//!
//! Everything that decides *what* should happen lives in [`crate::schedule`] and
//! [`crate::waste`]. This module supplies only what a value cannot: the mounted Things, the
//! `clock.tick@1` subscription, the mutex that makes a tick and a command atomic, the mapping
//! from an [`ActionConfig`] to a capability-checked `wrath_core` Request, and the log lines.
//!
//! # Clock policy
//!
//! The shell never calls a wall clock. Every instant comes from the `emitted_at` field of a
//! `clock.tick@1` Fact, so replaying a recorded tick stream reproduces the same transitions,
//! reminders and Requests. A tick older than the last evaluated instant is ignored by the pure
//! engine; a tick whose timestamp is outside the supported calendar is logged and dropped.
//!
//! # Startup policy
//!
//! A schedule emits a retained "not yet evaluated" `schedule.state@1` at mount time and adopts
//! whatever slot is active on its first tick without dispatching that slot's start actions.
//! Restarting the daemon must not replay an irrigation run. A waste collection publishes nothing
//! until its first tick, because a useful `next_date` needs an instant.
//!
//! # Request dispatch
//!
//! Each transition builds a Request derived from the tick that caused it, so the trace, the hop
//! budget and the monotonic provenance survive. The Request is submitted through a short-lived
//! capability session scoped to `PathGlob::any()` and `SchemaPattern::Any`; the bus still checks
//! the adapter's own manifest grants and the target Thing's `SafetyClass`. A target on a Critical
//! schema therefore still needs the host's pinned grant — the scheduler cannot widen it.

use std::sync::Arc;

use parking_lot::Mutex;
use wrath_adapter_sdk::schemas::ClockTick;
use wrath_adapter_sdk::wrath_core::{
    CorrelationId, DeliveryClass, Event, EventKind, GrantTarget, Path, PathGlob, SchemaName,
    SchemaPattern, CoreError,
};
use wrath_adapter_sdk::{
    AdapterApp, AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext, SdkError,
    SdkResult,
};

use crate::actions::ActionConfig;
use crate::config::SchedulerConfig;
use crate::schedule::{self, ScheduleCommand, ScheduleConfig, SchedulerState};
use crate::schemas;
use crate::waste::{self, WasteCollectionConfig, WasteScheduleConfig, WasteState};

struct ScheduleRuntime {
    config: ScheduleConfig,
    state: SchedulerState,
}

struct WasteRuntime {
    owner: WasteScheduleConfig,
    collection: WasteCollectionConfig,
    state: WasteState,
}

/// Builds the scheduler adapter for `config`.
///
/// The configuration is validated before anything is mounted, so a path outside the owned
/// prefix, an overlapping weekly slot, a malformed action or a duplicate Thing path fails here
/// rather than half-way through startup.
///
/// # Errors
///
/// Returns [`SdkError`] when the configuration is invalid or the adapter cannot be built.
pub fn build_scheduler_adapter(config: SchedulerConfig) -> SdkResult<Arc<AdapterApp>> {
    config
        .validate()
        .map_err(|err| SdkError::Protocol(err.to_string()))?;

    let mut builder = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .egress_none()
        .allow_clock_ticks()
        .register_schemas(schemas::all_schemas());

    for (target_path, schema) in config.action_targets() {
        let schema = SchemaName::parse(&schema)?;
        builder = builder.allow_request(&target_path, SchemaPattern::Exact(schema))?;
    }

    for schedule in &config.schedules {
        builder = install_schedule(builder, schedule.clone())?;
    }
    for waste_schedule in &config.waste_schedules {
        for collection in &waste_schedule.collections {
            builder = install_waste(builder, waste_schedule.clone(), collection.clone())?;
        }
    }

    Ok(Arc::new(builder.build()?))
}

fn install_schedule(
    mut builder: AdapterAppBuilder,
    config: ScheduleConfig,
) -> SdkResult<AdapterAppBuilder> {
    let path = config.path.clone();
    let runtime = Arc::new(Mutex::new(ScheduleRuntime {
        state: SchedulerState::initial(&config),
        config,
    }));

    builder = builder.mount_thing(
        &path,
        vec![schemas::schedule_state()],
        vec![schemas::schedule_command()],
    )?;

    let init_runtime = Arc::clone(&runtime);
    let init_path = path.clone();
    builder = builder.on_init(move |rt: AdapterRuntime| {
        let runtime = Arc::clone(&init_runtime);
        let path = init_path.clone();
        async move {
            let Some(thing) = rt.thing(&path) else {
                tracing::error!(path = %path, "A schedule is not set up in the hub; skipping its first state");
                return Ok(());
            };
            let view = {
                let guard = runtime.lock();
                schedule::view_at(&guard.config, &guard.state, None)
            };
            thing.emit_typed(&view)?;
            Ok(())
        }
    });

    let request_runtime = Arc::clone(&runtime);
    builder = builder.on_request::<ScheduleCommand, _, _>(
        &path,
        schemas::schedule_command(),
        move |request: RequestContext, command: ScheduleCommand| {
            let runtime = Arc::clone(&request_runtime);
            async move {
                let view = {
                    let mut guard = runtime.lock();
                    let next = schedule::apply_command(&guard.config, &guard.state, &command)
                        .map_err(|err| {
                            SdkError::handler("invalid_schedule_command", err.to_string())
                        })?;
                    let changed = next != guard.state;
                    let view = schedule::view_at(&guard.config, &next, next.last_evaluated_epoch);
                    if changed {
                        request.emit_typed_fact_caused_by(&view)?;
                    }
                    guard.state = next;
                    view
                };
                HandlerResponse::typed(&view)
            }
        },
    )?;

    let run_runtime = Arc::clone(&runtime);
    let run_path = path;
    builder = builder.on_run(move |rt: AdapterRuntime| {
        let runtime = Arc::clone(&run_runtime);
        let path = run_path.clone();
        async move {
            let Some(thing) = rt.thing(&path) else {
                tracing::error!(path = %path, "A schedule is not set up in the hub, so it cannot follow the clock");
                return Ok(());
            };
            let subscription = rt.subscribe_observer(
                "/**",
                SchemaPattern::Exact(wrath_adapter_sdk::schemas::clock_tick()),
                DeliveryClass::Latest { capacity: 256 },
            )?;
            let mut shutdown = rt.shutdown();
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    delivery = subscription.recv() => {
                        let Some(delivery) = delivery else { break };
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                        if !matches!(delivery.event.kind, EventKind::Fact) {
                            continue;
                        }
                        let Ok(tick) = serde_json::from_value::<ClockTick>(delivery.event.payload.clone())
                        else {
                            tracing::warn!(path = %path, "Ignored a clock tick the hub could not read");
                            continue;
                        };
                        let now_epoch = tick.emitted_at.timestamp();
                        let (view, effects, changed) = {
                            let mut guard = runtime.lock();
                            let outcome = schedule::reconcile(&guard.config, &guard.state, now_epoch);
                            guard.state = outcome.state;
                            let view = schedule::view_at(&guard.config, &guard.state, Some(now_epoch));
                            (view, outcome.effects, outcome.changed)
                        };
                        if changed {
                            if let Err(err) = thing.emit_typed_caused_by(&delivery.event, &view) {
                                tracing::error!(path = %path, error = %err, "Could not publish a schedule's state");
                            }
                        }
                        for action in effects {
                            dispatch_action(&rt, &delivery.event, &action).await;
                        }
                    }
                }
            }
            Ok(())
        }
    });

    Ok(builder)
}

fn install_waste(
    mut builder: AdapterAppBuilder,
    owner: WasteScheduleConfig,
    collection: WasteCollectionConfig,
) -> SdkResult<AdapterAppBuilder> {
    let path = owner.collection_path(&collection.key);
    let runtime = Arc::new(Mutex::new(WasteRuntime {
        owner,
        collection,
        state: WasteState::default(),
    }));

    builder = builder.mount_thing(
        &path,
        vec![schemas::waste_collection(), schemas::waste_reminder()],
        Vec::new(),
    )?;

    let run_runtime = Arc::clone(&runtime);
    let run_path = path;
    builder = builder.on_run(move |rt: AdapterRuntime| {
        let runtime = Arc::clone(&run_runtime);
        let path = run_path.clone();
        async move {
            let Some(thing) = rt.thing(&path) else {
                tracing::error!(path = %path, "A waste collection schedule is not set up in the hub, so it cannot follow the clock");
                return Ok(());
            };
            let subscription = rt.subscribe_observer(
                "/**",
                SchemaPattern::Exact(wrath_adapter_sdk::schemas::clock_tick()),
                DeliveryClass::Latest { capacity: 256 },
            )?;
            let mut shutdown = rt.shutdown();
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    delivery = subscription.recv() => {
                        let Some(delivery) = delivery else { break };
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                        if !matches!(delivery.event.kind, EventKind::Fact) {
                            continue;
                        }
                        let Ok(tick) = serde_json::from_value::<ClockTick>(delivery.event.payload.clone())
                        else {
                            tracing::warn!(path = %path, "Ignored a clock tick the hub could not read");
                            continue;
                        };
                        let now_epoch = tick.emitted_at.timestamp();
                        let outcome = {
                            let mut guard = runtime.lock();
                            let outcome = match waste::reconcile(
                                &guard.owner,
                                &guard.collection,
                                &guard.state,
                                now_epoch,
                            ) {
                                Ok(outcome) => outcome,
                                Err(err) => {
                                    tracing::warn!(
                                        path = %path,
                                        error = %err,
                                        "waste collection could not be evaluated"
                                    );
                                    continue;
                                }
                            };
                            guard.state = outcome.state.clone();
                            outcome
                        };
                        if outcome.changed {
                            if let Err(err) = thing.emit_typed_caused_by(&delivery.event, &outcome.view) {
                                tracing::error!(path = %path, error = %err, "Could not publish a waste collection day");
                            }
                        }
                        if let Some(reminder) = &outcome.reminder {
                            if let Err(err) = thing.emit_typed_caused_by(&delivery.event, reminder) {
                                tracing::error!(path = %path, error = %err, "Could not publish a waste collection reminder");
                            }
                        }
                        for action in &outcome.effects {
                            dispatch_action(&rt, &delivery.event, action).await;
                        }
                    }
                }
            }
            Ok(())
        }
    });

    Ok(builder)
}

async fn dispatch_action(rt: &AdapterRuntime, parent: &Event, action: &ActionConfig) {
    if let Err(err) = try_dispatch(rt, parent, action).await {
        tracing::warn!(
            target = %action.target_path,
            schema = %action.schema,
            error = %err,
            "scheduled action was not dispatched"
        );
    }
}

async fn try_dispatch(rt: &AdapterRuntime, parent: &Event, action: &ActionConfig) -> SdkResult<()> {
    let ctx = rt.ctx();
    let token = ctx
        .mint_stream_token(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            30,
        )
        .map_err(SdkError::Core)?;
    let session = ctx.open_session(&token).map_err(SdkError::Core)?;
    let path = Path::new(&action.target_path)?;
    let schema = SchemaName::parse(&action.schema)?;
    let thing_id = session.resolve_path(&path).ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
    let event = Event::derived_from(
        parent,
        thing_id,
        path,
        schema,
        action.payload.clone(),
        EventKind::Request {
            correlation_id: CorrelationId::mint(),
            deadline_ms: action.bounded_deadline_ms(),
        },
        ctx.principal().clone(),
        ctx.manifest().principal_kind.origin(),
    );
    session.request(event).await.map_err(SdkError::Core)?;
    Ok(())
}
