//! Host-side shell for the pure schedule and waste engines.
//!
//! Everything that decides *what* should happen lives in [`crate::schedule`] and
//! [`crate::waste`]. This module supplies only what a value cannot: the mounted Things, the
//! `clock.tick@1` subscription, the task that orders ticks and commands, the mapping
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

use std::collections::BTreeMap;
use tokio::sync::{mpsc, oneshot, watch};
use wrath_adapter_sdk::schemas::{ClockTick, TypedSchema};
use wrath_adapter_sdk::wrath_core::{
    CoreError, CorrelationId, Event, EventKind, GrantTarget, Path, PathGlob, SchemaName,
    SchemaPattern,
};
use wrath_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};

use crate::actions::ActionConfig;
use crate::config::SchedulerConfig;
use crate::schedule::{self, ScheduleCommand, SchedulerState};
use crate::schemas;
use crate::waste::{self, WasteState};

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct Checkpoint {
    schedules: BTreeMap<String, SchedulerState>,
    reminders: BTreeMap<String, String>,
}

impl Checkpoint {
    fn load(config: &SchedulerConfig, previous: Arc<Self>) -> SdkResult<Self> {
        let mut saved: Self = match config.state_file.as_ref().map(std::fs::File::open) {
            Some(Ok(file)) => serde_json::from_reader(file)?,
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => previous.as_ref().clone(),
        };
        saved
            .schedules
            .retain(|path, _| config.schedules.iter().any(|s| s.path == *path));
        for schedule in &config.schedules {
            let state = saved
                .schedules
                .entry(schedule.path.clone())
                .or_insert_with(|| SchedulerState::initial(schedule));
            // Never replay boundaries missed during downtime. Preserve an active
            // skip so its end action is also suppressed after a restart.
            state.last_evaluated_epoch = None;
            state.next = None;
            if state
                .skip_next
                .as_ref()
                .and_then(|skip| skip.slot_id.as_ref())
                .is_some_and(|id| !schedule.slots.iter().any(|slot| &slot.id == id))
            {
                state.skip_next = None;
            }
        }
        Ok(saved)
    }

    async fn save(&self, config: &SchedulerConfig) -> SdkResult<()> {
        let Some(file) = &config.state_file else {
            return Ok(());
        };
        let bytes = serde_json::to_vec(self)?;
        let file = file.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write;
            let tmp = file.with_extension(format!(
                "{}.tmp",
                wrath_adapter_sdk::wrath_core::CorrelationId::mint()
            ));
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut out = options.open(&tmp)?;
            out.write_all(&bytes)?;
            out.sync_all()?;
            std::fs::rename(tmp, &file)?;
            #[cfg(unix)]
            if let Some(dir) = file.parent().filter(|dir| !dir.as_os_str().is_empty()) {
                std::fs::File::open(dir)?.sync_all()?;
            }
            Ok(())
        })
        .await
        .map_err(std::io::Error::other)??;
        Ok(())
    }
}

struct Command {
    request: RequestContext,
    command: ScheduleCommand,
    answer: oneshot::Sender<SdkResult<HandlerResponse>>,
}

/// Builds the scheduler adapter, validating schedules and restoring command state.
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
        builder = builder.allow_request(
            &target_path,
            SchemaPattern::Exact(SchemaName::parse(&schema)?),
        )?;
    }
    let (publish, inbox) = watch::channel::<Option<mpsc::Sender<Command>>>(None);
    for schedule in &config.schedules {
        let inbox = inbox.clone();
        builder = builder
            .mount_thing(
                &schedule.path,
                vec![schemas::schedule_state()],
                vec![schemas::schedule_command()],
            )?
            .on_request::<ScheduleCommand, _, _>(
                &schedule.path,
                schemas::schedule_command(),
                move |request, command| {
                    let sender = inbox.borrow().clone();
                    async move {
                        let unavailable =
                            || SdkError::handler("unavailable", "Scheduler is not running");
                        let (answer, reply) = oneshot::channel();
                        sender
                            .ok_or_else(unavailable)?
                            .send(Command {
                                request,
                                command,
                                answer,
                            })
                            .await
                            .map_err(|_| unavailable())?;
                        reply.await.map_err(|_| unavailable())?
                    }
                },
            )?;
    }
    for owner in &config.waste_schedules {
        for collection in &owner.collections {
            builder = builder.mount_thing(
                owner.collection_path(&collection.key),
                vec![schemas::waste_collection(), schemas::waste_reminder()],
                Vec::new(),
            )?;
        }
    }

    let config = Arc::new(config);
    let init = config.clone();
    let (snapshot, _) = watch::channel(Arc::new(Checkpoint::default()));
    let loaded = snapshot.clone();
    builder = builder.on_init(move |rt: AdapterRuntime| {
        let config = init.clone();
        let loaded = loaded.clone();
        async move {
            let read = config.clone();
            let previous = loaded.borrow().clone();
            let saved = tokio::task::spawn_blocking(move || Checkpoint::load(&read, previous))
                .await
                .map_err(std::io::Error::other)??;
            for schedule in &config.schedules {
                if let Some(thing) = rt.thing(&schedule.path) {
                    thing.emit_typed(&schedule::view_at(
                        schedule,
                        &saved.schedules[&schedule.path],
                        None,
                    ))?;
                }
            }
            loaded.send_replace(Arc::new(saved));
            Ok(())
        }
    });
    builder = builder.on_run(move |rt| {
        let (sender, commands) = mpsc::channel(32);
        publish.send_replace(Some(sender));
        run(rt, config.clone(), snapshot.clone(), commands)
    });
    Ok(Arc::new(builder.build()?))
}

async fn apply(
    config: &SchedulerConfig,
    saved: &mut Checkpoint,
    request: RequestContext,
    command: ScheduleCommand,
) -> SdkResult<HandlerResponse> {
    let schedule = config
        .schedules
        .iter()
        .find(|s| s.path == request.path().as_str())
        .ok_or_else(|| SdkError::handler("unknown_schedule", "Unknown schedule"))?;
    let before = &saved.schedules[&schedule.path];
    let next = schedule::apply_command(schedule, before, &command)
        .map_err(|err| SdkError::handler("invalid_schedule_command", err.to_string()))?;
    let view = schedule::view_at(schedule, &next, next.last_evaluated_epoch);
    if &next != before {
        let mut trial = saved.clone();
        trial.schedules.insert(schedule.path.clone(), next);
        trial.save(config).await?;
        *saved = trial;
        request.emit_typed_fact_caused_by(&view)?;
    }
    HandlerResponse::typed(&view)
}

async fn run(
    rt: AdapterRuntime,
    config: Arc<SchedulerConfig>,
    latest: watch::Sender<Arc<Checkpoint>>,
    mut commands: mpsc::Receiver<Command>,
) -> SdkResult<()> {
    let mut saved = latest.borrow().as_ref().clone();
    let ticks = rt.subscribe_clock_ticks("/**")?;
    let mut shutdown = rt.shutdown();
    let mut streams = BTreeMap::<String, WasteState>::new();
    let mut actions = tokio::task::JoinSet::new();
    let mut dirty = false;
    // Keep at most one unpublished fact of each kind per path. Actions belong
    // only to the original transition and must never be replayed on retry.
    let mut schedules = BTreeMap::new();
    let mut collections = BTreeMap::new();
    let mut reminders = BTreeMap::new();
    loop {
        let delivery = tokio::select! {
            _ = shutdown.changed() => break,
            Some(_) = actions.join_next(), if !actions.is_empty() => continue,
            Some(cmd) = commands.recv() => {
                if !cmd.answer.is_closed() {
                    let result = apply(&config, &mut saved, cmd.request, cmd.command).await;
                    latest.send_replace(Arc::new(saved.clone()));
                    let _ = cmd.answer.send(result);
                }
                continue;
            }
            delivery = ticks.recv() => match delivery { Some(d) => d, None => break },
        };
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
        if delivery.event.kind != EventKind::Fact {
            continue;
        }
        let Ok(tick) = serde_json::from_value::<ClockTick>(delivery.event.payload.clone()) else {
            continue;
        };
        let now = tick.emitted_at.timestamp();
        let mut effects = Vec::new();
        let mut changed = false;
        for schedule in &config.schedules {
            let path = &schedule.path;
            let outcome = schedule::reconcile(schedule, &saved.schedules[path], now);
            saved.schedules.insert(path.clone(), outcome.state);
            if outcome.changed {
                changed = true;
                schedules.insert(path, schedule);
            }
            effects.extend(outcome.effects);
        }
        for owner in &config.waste_schedules {
            for collection in &owner.collections {
                let path = owner.collection_path(&collection.key);
                let current = streams.entry(path.clone()).or_insert_with(|| WasteState {
                    last_reminder_key: saved.reminders.get(&path).cloned(),
                    ..Default::default()
                });
                let outcome = match waste::reconcile(owner, collection, current, now) {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        tracing::warn!(%path, error = %err, "Could not evaluate waste collection");
                        continue;
                    }
                };
                *current = outcome.state;
                if !outcome.view.reminder_due {
                    reminders.remove(&path);
                }
                if outcome.changed {
                    collections.insert(path.clone(), outcome.view);
                }
                if let Some(reminder) = outcome.reminder {
                    if let Some(key) = &current.last_reminder_key {
                        saved.reminders.insert(path.clone(), key.clone());
                        changed = true;
                    }
                    reminders.insert(path, reminder);
                }
                effects.extend(outcome.effects);
            }
        }
        if changed {
            latest.send_replace(Arc::new(saved.clone()));
        }
        if changed || dirty {
            match saved.save(&config).await {
                Ok(()) => dirty = false,
                Err(error) => {
                    if !dirty {
                        tracing::error!(%error, "Could not save scheduler state; retrying next tick");
                    }
                    dirty = true;
                }
            }
        }
        schedules.retain(|&path, schedule| {
            // A command may have changed the schedule since a refused publish.
            let state = &saved.schedules[path];
            let view = schedule::view_at(schedule, state, state.last_evaluated_epoch);
            !publish_tick_fact(&rt, &delivery.event, path, &view)
        });
        collections.retain(|path, view| !publish_tick_fact(&rt, &delivery.event, path, view));
        reminders.retain(|path, reminder| !publish_tick_fact(&rt, &delivery.event, path, reminder));
        if !effects.is_empty() {
            let rt = rt.clone();
            actions.spawn(async move {
                for effect in effects {
                    dispatch_action(&rt, &delivery.event, &effect).await;
                }
            });
        }
    }
    Ok(())
}

fn publish_tick_fact<T: TypedSchema>(
    rt: &AdapterRuntime,
    tick: &Event,
    path: &str,
    payload: &T,
) -> bool {
    let Some(thing) = rt.thing(path) else {
        tracing::warn!(%path, "Scheduler target is unavailable");
        return false;
    };
    if let Err(error) = thing.emit_typed_caused_by(tick, payload) {
        tracing::warn!(%path, schema = %T::schema_name(), %error, "Could not share a scheduler update");
        return false;
    }
    true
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
    let thing_id = session
        .resolve_path(&path)
        .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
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
