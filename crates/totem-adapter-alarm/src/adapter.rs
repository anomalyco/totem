//! Thin async Totem bus shell for the alarm panel adapter.
//!
//! Everything effectful lives here and nowhere else: the `AdapterApp` builder, schema and Thing
//! mounting, observer subscriptions for sensor Facts and clock ticks, the wall clock used to
//! validate a tick, the mutex around the snapshot state, fact emission, and forwarded
//! `switch@1` / `notify.send.request@1` Requests to optional siren and notification targets.
//!
//! The reducer decides; this module only subscribes, serializes, emits and answers.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Value};
use totem_adapter_sdk::schemas as sdk_schemas;
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};
use totem_adapter_sdk::totem_core::{DeliveryClass, Event, Origin, Path, SchemaName, SchemaPattern, ThingId};

use crate::config::{AlarmConfig, SensorKind};
use crate::error::AlarmError;
use crate::reducer::{
    panel_state, AlarmCommand, AlarmEffect, AlarmInput, AlarmReducer, AlarmState,
};
use crate::schemas;

/// Default deadline for a forwarded siren or notification Request, in milliseconds.
pub const DEFAULT_REQUEST_DEADLINE_MS: u64 = 5_000;

/// Hard ceiling for a forwarded Request deadline, in milliseconds.
pub const MAX_REQUEST_DEADLINE_MS: u64 = 30_000;

/// Capacity of each sensor observer's `Latest` delivery queue.
const OBSERVER_CAPACITY: usize = 64;

/// One `security_system.request@1` write, as sent by the HomeKit Bridge.
///
/// The struct deliberately implements neither `Debug` nor `Serialize`: its `pin` field must
/// never be formatted into a log or a payload.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecuritySystemRequest {
    /// HAP target state string or `0..=3` numeric value.
    #[serde(default)]
    pub target_state: Option<Value>,
    /// Alternative current/target state string accepted for Flow writers.
    #[serde(default)]
    pub state: Option<Value>,
    /// Optional PIN. See [`crate::PinInput`].
    #[serde(default)]
    pub pin: Option<crate::PinInput>,
    /// Optional user slot.
    #[serde(default)]
    pub user_slot: Option<u8>,
    /// Force past an open contact when configuration allows it.
    #[serde(default)]
    pub force_arm: bool,
    /// Bypass open contacts for this arm session when configuration allows it.
    #[serde(default)]
    pub bypass_open_sensors: bool,
}

/// Action accepted by `alarm.control@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlAction {
    /// Arm to `mode`.
    Arm,
    /// Disarm and silence.
    Disarm,
    /// Trigger panic.
    Panic,
    /// Bypass `sensor`.
    Bypass,
    /// Remove `sensor` from the bypass set.
    Unbypass,
}

/// One `alarm.control@1` command.
///
/// The struct deliberately implements neither `Debug` nor `Serialize`: its `pin` field must
/// never be formatted into a log or a payload.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlarmControlRequest {
    /// Requested action.
    pub action: ControlAction,
    /// Target arm mode for `arm`.
    #[serde(default)]
    pub mode: Option<crate::ArmMode>,
    /// Alternative target string for `arm`.
    #[serde(default)]
    pub target_state: Option<String>,
    /// Optional PIN.
    #[serde(default)]
    pub pin: Option<crate::PinInput>,
    /// Optional user slot.
    #[serde(default)]
    pub user_slot: Option<u8>,
    /// Force past an open contact when configuration allows it.
    #[serde(default)]
    pub force_arm: bool,
    /// Bypass open contacts for this arm session when configuration allows it.
    #[serde(default)]
    pub bypass_open_sensors: bool,
    /// Sensor path for `bypass` / `unbypass`.
    #[serde(default)]
    pub sensor: Option<String>,
}

/// Factory for the alarm panel adapter.
#[derive(Debug, Clone, Copy, Default)]
pub struct AlarmAdapter;

impl AlarmAdapter {
    /// Builds the adapter for `config`.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError`] when the configuration is invalid or the adapter cannot be built.
    pub fn build(config: AlarmConfig) -> SdkResult<Arc<AdapterApp>> {
        build_alarm_adapter(config)
    }
}

/// Builds the alarm panel adapter for `config`.
///
/// The configuration and reducer are validated first, so a bad path, duplicate slot, hazard
/// sensor in the wrong zone or unsafe delay fails here rather than half-way through startup.
///
/// # Errors
///
/// Returns [`SdkError`] when validation fails or the `AdapterApp` cannot be constructed.
pub fn build_alarm_adapter(config: AlarmConfig) -> SdkResult<Arc<AdapterApp>> {
    config.validate().map_err(to_sdk)?;
    let reducer = Arc::new(AlarmReducer::from_config(&config).map_err(to_sdk)?);
    let state = Arc::new(Mutex::new(AlarmState::default()));
    let target_ids: Arc<Mutex<BTreeMap<String, ThingId>>> = Arc::new(Mutex::new(BTreeMap::new()));

    let panel_path = config.panel_path.clone();
    let max_clock_skew_secs = config.max_clock_skew_secs;
    let target_paths: Vec<String> = config
        .siren_targets
        .iter()
        .chain(config.notify_targets.iter())
        .cloned()
        .collect();
    let sensors_for_run: Vec<(String, SchemaName, SensorKind)> = config
        .sensors
        .iter()
        .map(|sensor| {
            (
                sensor.path.clone(),
                schema_name(sensor.kind.schema_name()),
                sensor.kind,
            )
        })
        .collect();

    let mut builder = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .egress_none()
        .allow_clock_ticks()
        .register_schemas(schemas::all_schemas())
        .register_schemas([sdk_schemas::switch_schema()])
        .mount_thing(
            &config.panel_path,
            vec![schemas::security_system(), schemas::alarm_event()],
            vec![schemas::security_system_request(), schemas::alarm_control()],
        )?;

    for sensor in &config.sensors {
        builder = builder.allow_receive(
            &sensor.path,
            SchemaPattern::Exact(schema_name(sensor.kind.schema_name())),
        )?;
    }
    for target in &config.siren_targets {
        builder = builder.allow_request(target, SchemaPattern::Exact(sdk_schemas::switch()))?;
    }
    for target in &config.notify_targets {
        builder =
            builder.allow_request(target, SchemaPattern::Exact(schemas::notify_send_request()))?;
    }
    for target in &target_paths {
        builder = builder.allow_receive(target, SchemaPattern::Any)?;
    }

    let init_path = panel_path.clone();
    builder = builder.on_init(move |rt: AdapterRuntime<()>| {
        let path = init_path.clone();
        async move {
            let Some(thing) = rt.thing(&path) else {
                tracing::error!(path = %path, "The alarm panel is not set up in the hub");
                return Ok(());
            };
            let payload = serde_json::to_value(crate::SecuritySystemState::initial())?;
            thing.emit(schemas::security_system(), payload)?;
            Ok(())
        }
    });

    let control_state = Arc::clone(&state);
    let control_reducer = Arc::clone(&reducer);
    let control_ids = Arc::clone(&target_ids);
    let control_path = panel_path.clone();
    builder = builder.on_request::<AlarmControlRequest, _, _>(
        &panel_path,
        schemas::alarm_control(),
        move |req: RequestContext<()>, payload: AlarmControlRequest| {
            let state = Arc::clone(&control_state);
            let reducer = Arc::clone(&control_reducer);
            let ids = Arc::clone(&control_ids);
            let path = control_path.clone();
            async move {
                let command = control_command(payload)?;
                handle_command(req, state, reducer, ids, path, command).await
            }
        },
    )?;

    let homekit_state = Arc::clone(&state);
    let homekit_reducer = Arc::clone(&reducer);
    let homekit_ids = Arc::clone(&target_ids);
    let homekit_path = panel_path.clone();
    builder = builder.on_request::<SecuritySystemRequest, _, _>(
        &panel_path,
        schemas::security_system_request(),
        move |req: RequestContext<()>, payload: SecuritySystemRequest| {
            let state = Arc::clone(&homekit_state);
            let reducer = Arc::clone(&homekit_reducer);
            let ids = Arc::clone(&homekit_ids);
            let path = homekit_path.clone();
            async move {
                let command = homekit_command(payload)?;
                handle_command(req, state, reducer, ids, path, command).await
            }
        },
    )?;

    let run_state = Arc::clone(&state);
    let run_reducer = Arc::clone(&reducer);
    let run_ids = Arc::clone(&target_ids);
    let run_path = panel_path.clone();
    builder = builder.on_run(move |rt: AdapterRuntime<()>| {
        let state = Arc::clone(&run_state);
        let reducer = Arc::clone(&run_reducer);
        let ids = Arc::clone(&run_ids);
        let path = run_path.clone();
        let sensors = sensors_for_run.clone();
        let targets = target_paths.clone();
        async move {
            let Some(panel) = rt.thing(&path) else {
                tracing::error!(path = %path, "The alarm panel is not set up in the hub, so its sensors cannot set it off");
                return Ok(());
            };

            let mut tasks = Vec::new();
            for (sensor_path, schema, kind) in sensors {
                let subscription = rt.subscribe_observer(
                    &sensor_path,
                    SchemaPattern::Exact(schema),
                    DeliveryClass::Latest {
                        capacity: OBSERVER_CAPACITY,
                    },
                )?;
                let state = Arc::clone(&state);
                let reducer = Arc::clone(&reducer);
                let ids = Arc::clone(&ids);
                let panel = panel.clone();
                let task_rt = rt.clone();
                let mut shutdown = rt.shutdown();
                tasks.push(tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            changed = shutdown.changed() => {
                                if changed.is_err() || *shutdown.borrow() {
                                    break;
                                }
                            }
                            maybe = subscription.recv() => {
                                let Some(delivery) = maybe else { break };
                                if let Some(ack) = delivery.ack {
                                    ack.ack();
                                }
                                if !matches!(delivery.event.kind, totem_adapter_sdk::totem_core::EventKind::Fact) {
                                    continue;
                                }
                                let Some(open) = parse_sensor_open(kind, &delivery.event.payload) else {
                                    tracing::debug!(
                                        path = %sensor_path,
                                        "alarm sensor payload does not carry a readable open bit"
                                    );
                                    continue;
                                };
                                let now = delivery.event.timestamp.timestamp();
                                let (plans, _) = reduce_and_emit(
                                    &state,
                                    &reducer,
                                    AlarmInput::Sensor {
                                        path: sensor_path.clone(),
                                        open,
                                        now_secs: now,
                                    },
                                    |schema, payload| panel.emit(schema, payload).map(|_| ()),
                                );
                                apply_requests(&task_rt, &ids, plans).await;
                            }
                        }
                    }
                }));
            }

            for target in targets {
                let subscription = rt.subscribe_observer(
                    &target,
                    SchemaPattern::Any,
                    DeliveryClass::Latest { capacity: 16 },
                )?;
                let ids = Arc::clone(&ids);
                let mut shutdown = rt.shutdown();
                let target = target.clone();
                tasks.push(tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            changed = shutdown.changed() => {
                                if changed.is_err() || *shutdown.borrow() {
                                    break;
                                }
                            }
                            maybe = subscription.recv() => {
                                let Some(delivery) = maybe else { break };
                                if let Some(ack) = delivery.ack {
                                    ack.ack();
                                }
                                ids.lock().insert(
                                    delivery.event.path.as_str().to_owned(),
                                    delivery.event.thing_id,
                                );
                                tracing::trace!(target = %target, "learned alarm target identity");
                            }
                        }
                    }
                }));
            }

            let clock_subscription = rt.subscribe_clock_ticks("/**")?;
            let clock_state = Arc::clone(&state);
            let clock_reducer = Arc::clone(&reducer);
            let clock_panel = panel.clone();
            let clock_rt = rt.clone();
            let mut clock_shutdown = rt.shutdown();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = clock_shutdown.changed() => {
                            if changed.is_err() || *clock_shutdown.borrow() {
                                break;
                            }
                        }
                        maybe = clock_subscription.recv() => {
                            let Some(delivery) = maybe else { break };
                            if let Some(ack) = delivery.ack {
                                ack.ack();
                            }
                            if !matches!(delivery.event.kind, totem_adapter_sdk::totem_core::EventKind::Fact) {
                                continue;
                            }
                            let Some(now) = trusted_tick(
                                &delivery.event.payload,
                                delivery.event.timestamp,
                                max_clock_skew_secs,
                            ) else {
                                tracing::debug!(
                                    tick = %delivery.event.timestamp,
                                    max_clock_skew_secs,
                                    "ignoring an implausible alarm clock tick"
                                );
                                continue;
                            };
                            let (plans, _) = reduce_and_emit(
                                &clock_state,
                                &clock_reducer,
                                AlarmInput::Tick { now_secs: now },
                                |schema, payload| clock_panel.emit(schema, payload).map(|_| ()),
                            );
                            apply_requests(&clock_rt, &ids, plans).await;
                        }
                    }
                }
            }));

            let mut shutdown = rt.shutdown();
            loop {
                if *shutdown.borrow() {
                    break;
                }
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
            for task in &tasks {
                task.abort();
            }
            Ok(())
        }
    });

    Ok(Arc::new(builder.build()?))
}

/// Applies one reducer input, emits its panel/event facts, stores the next state and returns the
/// forwarded siren/notification effects.
///
/// The state lock is held across read → reduce → emit → store. Every emit is synchronous and
/// never re-enters adapter code, so no `.await` happens under the guard. What the single
/// critical section buys is ordering: two concurrent commands can never leave the retained panel
/// fact opposite to the stored mode.
fn reduce_and_emit<F>(
    state: &Arc<Mutex<AlarmState>>,
    reducer: &AlarmReducer,
    input: AlarmInput,
    emit: F,
) -> (Vec<AlarmEffect>, Option<AlarmError>)
where
    F: Fn(SchemaName, Value) -> SdkResult<()>,
{
    let mut guard = state.lock();
    let outcome = reducer.reduce(&guard, input);

    for effect in &outcome.effects {
        let emitted = match effect {
            AlarmEffect::Panel { payload } => serde_json::to_value(payload)
                .map_err(SdkError::from)
                .and_then(|value| emit(schemas::security_system(), value)),
            AlarmEffect::Event { payload } => serde_json::to_value(payload)
                .map_err(SdkError::from)
                .and_then(|value| emit(schemas::alarm_event(), value)),
            AlarmEffect::Siren { .. } | AlarmEffect::Notify { .. } => Ok(()),
        };
        if let Err(err) = emitted {
            tracing::error!(error = %err, "Could not publish a change of the alarm panel");
        }
    }

    *guard = outcome.state;
    let requests = outcome
        .effects
        .into_iter()
        .filter(|effect| {
            matches!(
                effect,
                AlarmEffect::Siren { .. } | AlarmEffect::Notify { .. }
            )
        })
        .collect();
    (requests, outcome.rejection)
}

/// Handles one control Request through the same reducer path as sensor and tick inputs.
async fn handle_command(
    req: RequestContext<()>,
    state: Arc<Mutex<AlarmState>>,
    reducer: Arc<AlarmReducer>,
    target_ids: Arc<Mutex<BTreeMap<String, ThingId>>>,
    _panel_path: String,
    command: AlarmCommand,
) -> SdkResult<HandlerResponse> {
    let now = req.event.timestamp.timestamp();
    let (plans, rejection) = reduce_and_emit(
        &state,
        &reducer,
        AlarmInput::Command {
            command,
            now_secs: now,
        },
        |schema, payload| req.emit_fact_caused_by(schema, payload).map(|_| ()),
    );
    apply_requests(&req.runtime, &target_ids, plans).await;

    if let Some(err) = rejection {
        return Err(to_sdk(err));
    }

    let panel = panel_state(&state.lock());
    Ok(HandlerResponse::with_schema(
        schemas::security_system(),
        serde_json::to_value(&panel)?,
    ))
}

/// Forwards siren and notification requests to their configured targets.
async fn apply_requests(
    rt: &AdapterRuntime<()>,
    target_ids: &Arc<Mutex<BTreeMap<String, ThingId>>>,
    plans: Vec<AlarmEffect>,
) {
    // Targets are independent and each request is already bounded by
    // `DEFAULT_REQUEST_DEADLINE_MS`; run them together so a slow siren cannot delay the
    // notification or a control response by one full deadline per target.
    let mut tasks = tokio::task::JoinSet::new();
    for plan in plans {
        match plan {
            AlarmEffect::Siren { target, on } => {
                let rt = rt.clone();
                let ids = Arc::clone(target_ids);
                tasks.spawn(async move {
                    send_request(
                        &rt,
                        &ids,
                        &target,
                        sdk_schemas::switch(),
                        json!({ "on": on }),
                    )
                    .await;
                });
            }
            AlarmEffect::Notify { target, payload } => {
                let Ok(value) = serde_json::to_value(&payload) else {
                    tracing::error!(target = %target, "failed to serialize an alarm notification");
                    continue;
                };
                let rt = rt.clone();
                let ids = Arc::clone(target_ids);
                tasks.spawn(async move {
                    send_request(&rt, &ids, &target, schemas::notify_send_request(), value).await;
                });
            }
            AlarmEffect::Panel { .. } | AlarmEffect::Event { .. } => {}
        }
    }
    while tasks.join_next().await.is_some() {}
}

/// Sends one request to a target path, ignoring a target that is not mounted.
async fn send_request(
    rt: &AdapterRuntime<()>,
    target_ids: &Arc<Mutex<BTreeMap<String, ThingId>>>,
    target: &str,
    schema: SchemaName,
    payload: Value,
) {
    let Ok(path) = Path::new(target) else {
        tracing::warn!(target = %target, "configured alarm target is not a valid path");
        return;
    };
    let Some(thing_id) = target_ids.lock().get(target).copied() else {
        tracing::debug!(target = %target, "alarm target identity has not been observed yet");
        return;
    };
    let event = Event::request(
        thing_id,
        path,
        schema,
        payload,
        DEFAULT_REQUEST_DEADLINE_MS,
        rt.ctx().principal().clone(),
        Origin::Adapter,
    );
    match tokio::time::timeout(
        Duration::from_millis(DEFAULT_REQUEST_DEADLINE_MS),
        rt.ctx().request(event),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            tracing::warn!(target = %target, error = %err, "alarm target request failed");
        }
        Err(_) => {
            tracing::warn!(target = %target, "alarm target request timed out");
        }
    }
}

/// Converts a `security_system.request@1` payload into a reducer command.
fn homekit_command(payload: SecuritySystemRequest) -> SdkResult<AlarmCommand> {
    let target = payload
        .target_state
        .or(payload.state)
        .ok_or_else(|| SdkError::handler("missing_field", "target_state is required"))?;
    match parse_target(&target)? {
        None => Ok(AlarmCommand::Disarm {
            pin: payload.pin,
            user_slot: payload.user_slot,
        }),
        Some(mode) => Ok(AlarmCommand::Arm {
            mode,
            pin: payload.pin,
            user_slot: payload.user_slot,
            force_arm: payload.force_arm,
            bypass_open_sensors: payload.bypass_open_sensors,
        }),
    }
}

/// Converts an `alarm.control@1` payload into a reducer command.
fn control_command(payload: AlarmControlRequest) -> SdkResult<AlarmCommand> {
    match payload.action {
        ControlAction::Arm => {
            let mode = payload
                .mode
                .or_else(|| {
                    payload
                        .target_state
                        .as_deref()
                        .and_then(crate::ArmMode::parse)
                })
                .ok_or_else(|| {
                    SdkError::handler(
                        "missing_field",
                        "mode or a parseable target_state is required for arm",
                    )
                })?;
            Ok(AlarmCommand::Arm {
                mode,
                pin: payload.pin,
                user_slot: payload.user_slot,
                force_arm: payload.force_arm,
                bypass_open_sensors: payload.bypass_open_sensors,
            })
        }
        ControlAction::Disarm => Ok(AlarmCommand::Disarm {
            pin: payload.pin,
            user_slot: payload.user_slot,
        }),
        ControlAction::Panic => Ok(AlarmCommand::Panic {
            pin: payload.pin,
            user_slot: payload.user_slot,
        }),
        ControlAction::Bypass | ControlAction::Unbypass => {
            let sensor = payload
                .sensor
                .ok_or_else(|| SdkError::handler("missing_field", "sensor is required"))?;
            if payload.action == ControlAction::Bypass {
                Ok(AlarmCommand::Bypass {
                    sensor,
                    pin: payload.pin,
                    user_slot: payload.user_slot,
                })
            } else {
                Ok(AlarmCommand::Unbypass {
                    sensor,
                    pin: payload.pin,
                    user_slot: payload.user_slot,
                })
            }
        }
    }
}

/// Parses a HomeKit or Totem target value into `None` for disarmed or `Some(mode)` for arm.
fn parse_target(value: &Value) -> SdkResult<Option<crate::ArmMode>> {
    if let Some(text) = value.as_str() {
        let text = text.trim();
        if text.eq_ignore_ascii_case("disarmed") || text.eq_ignore_ascii_case("off") {
            return Ok(None);
        }
        return crate::ArmMode::parse(text).map(Some).ok_or_else(|| {
            SdkError::handler(
                "unsupported_value",
                format!("unsupported target state '{text}'"),
            )
        });
    }
    if let Some(number) = value.as_u64() {
        if number == 3 {
            return Ok(None);
        }
        if let Some(mode) = u8::try_from(number)
            .ok()
            .and_then(crate::ArmMode::from_hap_target)
        {
            return Ok(Some(mode));
        }
    }
    Err(SdkError::handler(
        "unsupported_value",
        "target_state must be a supported string or 0..=3",
    ))
}

/// Reads the normalized open/hazard bit from a sensor payload.
fn parse_sensor_open(kind: SensorKind, payload: &Value) -> Option<bool> {
    match kind {
        SensorKind::Contact => payload.get("open").and_then(Value::as_bool).or_else(|| {
            payload
                .get("contact")
                .and_then(Value::as_bool)
                .map(|closed| !closed)
        }),
        SensorKind::Motion | SensorKind::Smoke | SensorKind::Leak | SensorKind::Co => {
            payload.get("detected").and_then(Value::as_bool)
        }
        SensorKind::Occupancy => payload.get("occupied").and_then(Value::as_bool),
    }
}

/// Returns the trusted epoch-second value of a clock tick, or `None` when it is too far from
/// wall-clock time to be a real tick.
fn trusted_tick(payload: &Value, event_time: DateTime<Utc>, max_skew_secs: i64) -> Option<i64> {
    let tick = payload
        .get("emitted_at")
        .and_then(Value::as_str)
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|parsed| parsed.with_timezone(&Utc))
        .unwrap_or(event_time);
    let wall = totem_adapter_sdk::totem_core::monotonic_utc_now();
    if tick.signed_duration_since(wall).num_seconds().abs() > max_skew_secs {
        None
    } else {
        Some(tick.timestamp())
    }
}

/// Parses a static schema name known at compile time.
fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name is valid")
}

/// Maps a reducer rejection onto a correlated `adapter.error@1` response code.
fn to_sdk(err: AlarmError) -> SdkError {
    SdkError::handler(err.code(), err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensor_payloads_are_read_by_their_canonical_shapes() {
        assert_eq!(
            parse_sensor_open(SensorKind::Contact, &json!({"open": true})),
            Some(true)
        );
        assert_eq!(
            parse_sensor_open(
                SensorKind::Contact,
                &json!({"contact": false, "open": false})
            ),
            Some(false)
        );
        assert_eq!(
            parse_sensor_open(SensorKind::Contact, &json!({"contact": false})),
            Some(true)
        );
        assert_eq!(
            parse_sensor_open(SensorKind::Motion, &json!({"detected": true})),
            Some(true)
        );
        assert_eq!(
            parse_sensor_open(SensorKind::Occupancy, &json!({"occupied": true})),
            Some(true)
        );
        assert_eq!(
            parse_sensor_open(SensorKind::Leak, &json!({"detected": false})),
            Some(false)
        );
        assert_eq!(parse_sensor_open(SensorKind::Smoke, &json!({})), None);
    }

    #[test]
    fn targets_accept_strings_numbers_and_reject_the_rest() {
        assert_eq!(parse_target(&json!("disarmed")).unwrap(), None);
        assert_eq!(
            parse_target(&json!("armed_night")).unwrap(),
            Some(crate::ArmMode::ArmedNight)
        );
        assert_eq!(parse_target(&json!(3)).unwrap(), None);
        assert_eq!(
            parse_target(&json!(0)).unwrap(),
            Some(crate::ArmMode::ArmedHome)
        );
        assert!(parse_target(&json!(4)).is_err());
        assert!(parse_target(&json!("triggered")).is_err());
    }

    #[test]
    fn a_far_future_tick_is_refused() {
        let wall = Utc::now();
        assert_eq!(trusted_tick(&json!({}), wall, 300), Some(wall.timestamp()));
        let far = wall + chrono::Duration::seconds(302);
        assert!(trusted_tick(&json!({ "emitted_at": far.to_rfc3339() }), wall, 300).is_none());
    }
}
