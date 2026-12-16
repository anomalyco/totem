//! Thin async Wrath bus shell for the alarm panel adapter.
//!
//! Everything effectful lives here and nowhere else: the `AdapterApp` builder, schema and Thing
//! mounting, observer subscriptions for sensor Facts and clock ticks, the wall clock used to
//! validate a tick, the single owner of the panel state, fact emission, and forwarded
//! `switch@1` / `notify.send.request@1` Requests to optional siren and notification targets.
//!
//! The reducer decides; this module only subscribes, serializes, emits and answers.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch};
use wrath_adapter_sdk::schemas as sdk_schemas;
use wrath_adapter_sdk::wrath_core::{
    DeliveryClass, Event, EventKind, GrantTarget, Origin, Path, SchemaName, SchemaPattern,
};
use wrath_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};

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
    let panel_path = config.panel_path.clone();
    let target_paths: Vec<String> = config
        .siren_targets
        .iter()
        .chain(config.notify_targets.iter())
        .cloned()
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

    let (initial, _) = watch::channel(Arc::new(AlarmState::default()));
    let loaded = initial.clone();
    let config = Arc::new(config);
    let init_config = config.clone();
    let init_reducer = reducer.clone();
    builder = builder.on_init(move |rt: AdapterRuntime<()>| {
        let config = init_config.clone();
        let loaded = loaded.clone();
        let reducer = init_reducer.clone();
        async move {
            let state = PanelSnapshot::restore(&config, &reducer)
                .await?
                .unwrap_or_else(|| loaded.borrow().as_ref().clone());
            let panel = rt
                .thing(&config.panel_path)
                .ok_or_else(|| SdkError::Protocol("Alarm panel is missing".into()))?;
            panel.emit(
                schemas::security_system(),
                serde_json::to_value(panel_state(&state))?,
            )?;
            loaded.send_replace(Arc::new(state));
            Ok(())
        }
    });
    let (publish, inbox) = watch::channel::<Option<mpsc::Sender<Command>>>(None);
    let controls = inbox.clone();
    builder = builder.on_request::<AlarmControlRequest, _, _>(
        &panel_path,
        schemas::alarm_control(),
        move |req, payload| submit(controls.clone(), req, control_command(payload)),
    )?;
    builder = builder.on_request::<SecuritySystemRequest, _, _>(
        &panel_path,
        schemas::security_system_request(),
        move |req, payload| submit(inbox.clone(), req, homekit_command(payload)),
    )?;
    builder = builder.on_run(move |rt| {
        let (sender, commands) = mpsc::channel(32);
        publish.send_replace(Some(sender));
        run(
            rt,
            config.clone(),
            reducer.clone(),
            initial.clone(),
            commands,
        )
    });
    Ok(Arc::new(builder.build()?))
}

/// Only reducer state goes to disk. No PIN input or verifier is part of this snapshot.
#[derive(serde::Serialize, Deserialize)]
struct PanelSnapshot {
    path: String,
    state: AlarmState,
}

impl PanelSnapshot {
    async fn restore(
        config: &AlarmConfig,
        reducer: &AlarmReducer,
    ) -> SdkResult<Option<AlarmState>> {
        let Some(file) = &config.state_file else {
            return Ok(None);
        };
        let bytes = match tokio::fs::read(file).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut saved: Self = serde_json::from_slice(&bytes)?;
        if saved.path != config.panel_path {
            return Err(SdkError::Protocol(
                "Alarm checkpoint belongs to another panel".into(),
            ));
        }
        saved
            .state
            .sensors
            .retain(|path, _| reducer.sensor(path).is_some());
        saved
            .state
            .bypassed
            .retain(|path| reducer.sensor(path).is_some());
        Ok(Some(saved.state))
    }

    async fn save(config: &AlarmConfig, state: &AlarmState) -> SdkResult<()> {
        use tokio::io::AsyncWriteExt;
        let Some(file) = &config.state_file else {
            return Ok(());
        };
        let snapshot = Self {
            path: config.panel_path.clone(),
            state: state.clone(),
        };
        let tmp = file.with_extension(format!(
            "{}.tmp",
            wrath_adapter_sdk::wrath_core::CorrelationId::mint()
        ));
        let mut options = tokio::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut writer = options.open(&tmp).await?;
        writer.write_all(&serde_json::to_vec(&snapshot)?).await?;
        writer.flush().await?;
        writer.sync_all().await?;
        drop(writer);
        tokio::fs::rename(tmp, file).await?;
        #[cfg(unix)]
        if let Some(dir) = file.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            tokio::fs::File::open(dir).await?.sync_all().await?;
        }
        Ok(())
    }
}

struct Command {
    request: RequestContext,
    command: AlarmCommand,
    reply: oneshot::Sender<SdkResult<HandlerResponse>>,
}

async fn submit(
    inbox: watch::Receiver<Option<mpsc::Sender<Command>>>,
    request: RequestContext,
    command: SdkResult<AlarmCommand>,
) -> SdkResult<HandlerResponse> {
    let unavailable = || SdkError::handler("unavailable", "Alarm is not running");
    let sender = inbox.borrow().clone().ok_or_else(unavailable)?;
    let (reply, answer) = oneshot::channel();
    sender
        .send(Command {
            request,
            command: command?,
            reply,
        })
        .await
        .map_err(|_| unavailable())?;
    answer.await.map_err(|_| unavailable())?
}

async fn run(
    rt: AdapterRuntime,
    config: Arc<AlarmConfig>,
    reducer: Arc<AlarmReducer>,
    latest: watch::Sender<Arc<AlarmState>>,
    mut commands: mpsc::Receiver<Command>,
) -> SdkResult<()> {
    let mut state = latest.borrow().as_ref().clone();
    let mut shutdown = rt.shutdown();
    let panel = rt
        .thing(&config.panel_path)
        .ok_or_else(|| SdkError::Protocol("Alarm panel is missing".into()))?;
    let clock = rt.subscribe_clock_ticks("/**")?;
    let (reports, mut readings) = mpsc::channel(OBSERVER_CAPACITY);
    let mut observers = tokio::task::JoinSet::new();
    for sensor in &config.sensors {
        let sub = rt.subscribe_observer(
            &sensor.path,
            SchemaPattern::Exact(schema_name(sensor.kind.schema_name())),
            DeliveryClass::Latest {
                capacity: OBSERVER_CAPACITY,
            },
        )?;
        let reports = reports.clone();
        let kind = sensor.kind;
        observers.spawn(async move {
            while let Some(delivery) = sub.recv().await {
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
                let event = delivery.event;
                if event.kind != EventKind::Fact {
                    continue;
                }
                let Some(open) = parse_sensor_open(kind, &event.payload) else {
                    continue;
                };
                let input = AlarmInput::Sensor {
                    path: event.path.to_string(),
                    open,
                    now_secs: event.timestamp.timestamp(),
                };
                if reports.send(input).await.is_err() {
                    break;
                }
            }
        });
    }

    let mut dirty = false;
    let mut forwards = tokio::task::JoinSet::new();
    if matches!(
        state.mode,
        crate::AlarmMode::Triggered | crate::AlarmMode::Panic
    ) {
        let plans = config
            .siren_targets
            .iter()
            .map(|target| AlarmEffect::Siren {
                target: target.clone(),
                on: true,
            })
            .collect();
        let runtime = rt.clone();
        forwards.spawn(async move { apply_requests(&runtime, plans).await });
    }

    loop {
        let (input, request) = tokio::select! {
            _ = shutdown.changed() => break,
            Some(_) = forwards.join_next(), if !forwards.is_empty() => continue,
            Some(input) = readings.recv() => (input, None),
            Some(cmd) = commands.recv() => {
                if cmd.reply.is_closed() { continue; }
                let now_secs = cmd.request.event.timestamp.timestamp();
                (AlarmInput::Command { command: cmd.command, now_secs }, Some((cmd.request, cmd.reply)))
            }
            tick = clock.recv() => {
                let Some(tick) = tick else { break };
                if let Some(ack) = tick.ack { ack.ack(); }
                if tick.event.kind != EventKind::Fact { continue; }
                let Some(now_secs) = trusted_tick(&tick.event.payload, tick.event.timestamp, config.max_clock_skew_secs) else { continue };
                (AlarmInput::Tick { now_secs }, None)
            }
        };
        let outcome = reducer.reduce(&state, input);
        // A heartbeat alone changes no decision worth committing.
        state.last_tick_secs = outcome.state.last_tick_secs;
        if dirty || state != outcome.state {
            // A storage fault cannot silence a sensor, panic, or lockout. Keep
            // those changes live and retry on the next tick. Refuse ordinary
            // control changes that would be lost on restart.
            if let Err(error) = PanelSnapshot::save(&config, &outcome.state).await {
                if !dirty {
                    tracing::error!(%error, "Could not save the alarm panel");
                }
                dirty = true;
                if outcome.rejection.is_none() && outcome.state.mode != crate::AlarmMode::Panic {
                    if let Some((_, reply)) = request {
                        let _ = reply.send(Err(SdkError::handler(
                            "state_not_saved", "Could not save the alarm panel",
                        )));
                        continue;
                    }
                }
            } else {
                dirty = false;
            }
            latest.send_replace(Arc::new(outcome.state.clone()));
        }
        state = outcome.state;
        let mut plans = Vec::new();
        for effect in outcome.effects {
            let (schema, value) = match effect {
                AlarmEffect::Panel { payload } => {
                    (schemas::security_system(), serde_json::to_value(payload)?)
                }
                AlarmEffect::Event { payload } => {
                    (schemas::alarm_event(), serde_json::to_value(payload)?)
                }
                plan => {
                    plans.push(plan);
                    continue;
                }
            };
            let emitted = match &request {
                Some((req, _)) => req.emit_fact_caused_by(schema, value),
                None => panel.emit(schema, value),
            };
            if let Err(error) = emitted {
                tracing::error!(%error, "Could not publish an alarm transition");
            }
        }
        if let Some((_, reply)) = request {
            let result = match outcome.rejection {
                Some(err) => Err(to_sdk(err)),
                None => Ok(HandlerResponse::with_schema(
                    schemas::security_system(),
                    serde_json::to_value(panel_state(&state))?,
                )),
            };
            let _ = reply.send(result);
        }
        if !plans.is_empty() {
            let runtime = rt.clone();
            forwards.spawn(async move { apply_requests(&runtime, plans).await });
        }
    }
    Ok(())
}

/// Forwards siren and notification requests to their configured targets.
async fn apply_requests(rt: &AdapterRuntime<()>, plans: Vec<AlarmEffect>) {
    // Targets are independent and each request is already bounded by
    // `DEFAULT_REQUEST_DEADLINE_MS`; run them together so a slow siren cannot delay the
    // notification or a control response by one full deadline per target.
    let mut tasks = tokio::task::JoinSet::new();
    for plan in plans {
        match plan {
            AlarmEffect::Siren { target, on } => {
                let rt = rt.clone();
                tasks.spawn(async move {
                    send_request(&rt, &target, sdk_schemas::switch(), json!({ "on": on })).await;
                });
            }
            AlarmEffect::Notify { target, payload } => {
                let Ok(value) = serde_json::to_value(&payload) else {
                    tracing::error!(target = %target, "failed to serialize an alarm notification");
                    continue;
                };
                let rt = rt.clone();
                tasks.spawn(async move {
                    send_request(&rt, &target, schemas::notify_send_request(), value).await;
                });
            }
            AlarmEffect::Panel { .. } | AlarmEffect::Event { .. } => {}
        }
    }
    while tasks.join_next().await.is_some() {}
}

/// Sends one request to a target path, ignoring a target that is not mounted.
async fn send_request(rt: &AdapterRuntime<()>, target: &str, schema: SchemaName, payload: Value) {
    let Ok(path) = Path::new(target) else {
        tracing::warn!(target = %target, "configured alarm target is not a valid path");
        return;
    };
    let Some(thing_id) = rt
        .ctx()
        .mint_stream_token(GrantTarget::ExactPath(path.clone()), SchemaPattern::Any, 30)
        .and_then(|token| rt.ctx().open_session(&token))
        .ok()
        .and_then(|session| session.resolve_path(&path))
    else {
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

/// Parses a HomeKit or Wrath target value into `None` for disarmed or `Some(mode)` for arm.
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
    let wall = wrath_adapter_sdk::wrath_core::monotonic_utc_now();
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
