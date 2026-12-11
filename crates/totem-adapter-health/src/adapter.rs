//! Thin async shell: configuration, shared state and [`AdapterApp`] wiring.
//!
//! The shell does only what an adapter must do: subscribe, timestamp, call the pure reducer,
//! and publish the returned Facts with the triggering event as their cause. Every decision
//! about low batteries, stale Things, dangling references and time-in-state lives in
//! [`crate::core::HealthAuditorReducer`].
//!
//! # Things
//!
//! | Path | Emits | Accepts |
//! | --- | --- | --- |
//! | `<prefix>/battery` | `battery.summary@1` | `battery.replaced.request@1` |
//! | `<prefix>/alerts` | `battery.alert@1` | — |
//! | `<prefix>/stale` | `health.stale@1` | — |
//! | `<prefix>/audit` | `health.audit@1` | — |
//! | `<prefix>/time-in-state` | `health.time_in_state@1` | — |
//!
//! # Tasks
//!
//! - **Observer** (`on_run`): a `/**` passive observer with an `Any` receive grant. It ignores
//!   this adapter's own prefix, handles `battery@1` Facts, updates watched Things and feeds the
//!   configured time-in-state trackers. Every derived Fact is emitted causally.
//! - **Evaluator** (`on_run`): ticks every `evaluate_interval_ms`, refreshes the live PathTree
//!   through the public session API, advances watchdogs and milestones and emits an audit when
//!   its content changed.
//! - **Request handler**: `battery.replaced.request@1` records a replacement and clears the
//!   low latch. An unknown path answers `adapter.error@1` / `unknown_battery`.
//!
//! The adapter declares no network egress. Its `/**` receive grant discloses bus-wide activity
//! metadata (`battery@1` readings and activity on watched paths), so a grant on its Things is
//! as sensitive as a grant on the Things it summarises. The adapter never writes another
//! adapter's state and never requests another adapter's Thing.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use parking_lot::Mutex;
use totem_adapter_sdk::schemas::TypedSchema;
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult, ThingHandle,
};
use totem_adapter_sdk::totem_core::{
    AdapterContext, Delivery, DeliveryClass, Event, EventKind, GrantTarget, Path, PathGlob,
    SchemaPattern,
};

use crate::config::HealthConfig;
use crate::core::{battery_reading_from_payload, HealthAuditorReducer, HealthOutput};
use crate::error::{HealthError, HealthResult};
use crate::schemas::{
    self, battery_replaced_request_name, battery_summary_name, BatteryReplacedRequest,
    BatteryReplacedResponse,
};

/// Default path of the battery summary/control Thing.
pub const SUMMARY_THING_PATH: &str = "/adapters/health/battery";

/// Default path of the battery alert Thing.
pub const ALERT_THING_PATH: &str = "/adapters/health/alerts";

/// Default path of the watchdog Thing.
pub const STALE_THING_PATH: &str = "/adapters/health/stale";

/// Default path of the audit Thing.
pub const AUDIT_THING_PATH: &str = "/adapters/health/audit";

/// Default path of the time-in-state Thing.
pub const TIME_IN_STATE_THING_PATH: &str = "/adapters/health/time-in-state";

/// Default observer capacity.
pub const OBSERVER_CAPACITY: usize = 1_024;

/// Lifetime of the capability token used to read the live path list.
const SESSION_TOKEN_TTL_SECS: u64 = 60;

/// Config, reducer and live-path snapshot shared by every shell task.
pub struct HealthState {
    config: Arc<HealthConfig>,
    reducer: Mutex<HealthAuditorReducer>,
    live_paths: Mutex<BTreeSet<String>>,
    owned_prefix: Path,
}

impl HealthState {
    /// Builds the shared state and validates the configuration.
    ///
    /// # Errors
    ///
    /// Returns a configuration error when the config or prefix is unusable.
    pub fn new(config: HealthConfig) -> HealthResult<Self> {
        config.validate()?;
        let owned_prefix =
            Path::new(&config.owned_prefix).map_err(|err| HealthError::InvalidPath {
                path: config.owned_prefix.clone(),
                reason: err.to_string(),
            })?;
        let reducer = HealthAuditorReducer::new(&config, Utc::now())?;
        Ok(Self {
            config: Arc::new(config),
            reducer: Mutex::new(reducer),
            live_paths: Mutex::new(BTreeSet::new()),
            owned_prefix,
        })
    }

    /// Returns the validated configuration.
    pub fn config(&self) -> &HealthConfig {
        &self.config
    }

    /// Returns the current battery summary.
    pub fn summary(&self) -> crate::schemas::BatterySummary {
        self.reducer.lock().summary(Utc::now())
    }

    /// Returns a copy of the last live-path snapshot.
    pub fn live_paths(&self) -> BTreeSet<String> {
        self.live_paths.lock().clone()
    }

    fn replace_live_paths(&self, paths: BTreeSet<String>) {
        *self.live_paths.lock() = paths;
    }

    /// Feeds one observed Fact to the pure reducer and returns its outputs.
    ///
    /// Invalid battery readings and untracked payloads are ignored with a log line rather than
    /// turning a malformed peer event into a failed observer task.
    fn record_fact(&self, event: &Event) -> Vec<HealthOutput> {
        let mut reducer = self.reducer.lock();
        let path = event.path.as_str();
        let mut outputs = Vec::new();

        if event.schema == schemas::battery_level_name() {
            match battery_reading_from_payload(&event.payload) {
                Some(reading) => {
                    match reducer.observe_battery_reading(path, reading, event.timestamp) {
                        Ok(battery_outputs) => outputs.extend(battery_outputs),
                        Err(err) => {
                            tracing::warn!(path, error = %err, "ignored invalid battery reading");
                        }
                    }
                }
                None => {
                    tracing::debug!(
                        path,
                        "battery@1 payload carries no usable percentage or low-battery status"
                    );
                    if reducer.is_watched(path) {
                        outputs.extend(reducer.observe_watch(path, event.timestamp));
                    }
                }
            }
        } else if reducer.is_watched(path) {
            outputs.extend(reducer.observe_watch(path, event.timestamp));
        }

        if reducer.tracks_state(path) {
            outputs.extend(reducer.observe_state(path, &event.payload, event.timestamp));
        }

        outputs
    }

    fn evaluate_outputs(&self, now: chrono::DateTime<Utc>) -> Vec<HealthOutput> {
        let live = self.live_paths.lock().clone();
        let mut reducer = self.reducer.lock();
        let mut outputs = reducer.evaluate(now);
        if let Some(audit) = reducer.audit(now, &live) {
            outputs.push(audit);
        }
        outputs
    }

    fn replacement_outputs(
        &self,
        path: &str,
        now: chrono::DateTime<Utc>,
    ) -> HealthResult<(Vec<HealthOutput>, BatteryReplacedResponse)> {
        let mut reducer = self.reducer.lock();
        let outputs = reducer.mark_replaced(path, now)?;
        let snapshot = reducer
            .battery(path)
            .ok_or_else(|| HealthError::UnknownBattery(path.to_owned()))?;
        let response = BatteryReplacedResponse {
            ok: true,
            path: snapshot.path,
            replaced_at: snapshot.last_replaced,
            percent: snapshot.percent,
            low: Some(snapshot.low),
            threshold_percent: Some(snapshot.threshold_percent),
            message: Some("battery replacement recorded; low latch cleared".to_owned()),
        };
        Ok((outputs, response))
    }
}

impl std::fmt::Debug for HealthState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HealthState")
            .field("config", &self.config)
            .field("owned_prefix", &self.owned_prefix)
            .finish_non_exhaustive()
    }
}

/// Returns the summary/control Thing path under `prefix`.
pub fn summary_thing_path(prefix: &Path) -> String {
    child(prefix, "battery")
}

/// Returns the alert Thing path under `prefix`.
pub fn alert_thing_path(prefix: &Path) -> String {
    child(prefix, "alerts")
}

/// Returns the watchdog Thing path under `prefix`.
pub fn stale_thing_path(prefix: &Path) -> String {
    child(prefix, "stale")
}

/// Returns the audit Thing path under `prefix`.
pub fn audit_thing_path(prefix: &Path) -> String {
    child(prefix, "audit")
}

/// Returns the time-in-state Thing path under `prefix`.
pub fn time_in_state_thing_path(prefix: &Path) -> String {
    child(prefix, "time-in-state")
}

fn child(prefix: &Path, segment: &str) -> String {
    format!("{}/{}", prefix.as_str().trim_end_matches('/'), segment)
}

/// Builds the runnable health adapter.
///
/// # Errors
///
/// Returns [`SdkError`] when the configuration is invalid or a Thing/route cannot be declared.
pub fn build_health_app(config: HealthConfig) -> SdkResult<Arc<AdapterApp<HealthState>>> {
    config.validate().map_err(SdkError::from)?;
    let owned_prefix = Path::new(&config.owned_prefix).map_err(HealthError::from)?;
    let summary_path = summary_thing_path(&owned_prefix);
    let alert_path = alert_thing_path(&owned_prefix);
    let stale_path = stale_thing_path(&owned_prefix);
    let audit_path = audit_thing_path(&owned_prefix);
    let time_path = time_in_state_thing_path(&owned_prefix);
    let state = HealthState::new(config).map_err(SdkError::from)?;

    let app = AdapterApp::builder(&state.config.adapter_name, owned_prefix.as_str())?
        .with_state(state)
        .version(env!("CARGO_PKG_VERSION"))
        .egress_none()
        .register_schemas(schemas::all_schemas())
        .emit_schemas(schemas::emitted_schema_names())
        .allow_receive("/**", SchemaPattern::Any)?
        .mount_thing(
            summary_path.clone(),
            vec![battery_summary_name()],
            vec![battery_replaced_request_name()],
        )?
        .mount_thing(alert_path, vec![schemas::battery_alert_name()], Vec::new())?
        .mount_thing(stale_path, vec![schemas::health_stale_name()], Vec::new())?
        .mount_thing(audit_path, vec![schemas::health_audit_name()], Vec::new())?
        .mount_thing(
            time_path,
            vec![schemas::health_time_in_state_name()],
            Vec::new(),
        )?
        .on_request_typed::<BatteryReplacedRequest, _, _>(
            summary_path,
            |req: RequestContext<HealthState>, payload: BatteryReplacedRequest| async move {
                let state = req.state_arc();
                let now = Utc::now();
                let (outputs, response) = state.replacement_outputs(&payload.path, now)?;
                emit_outputs(&req.runtime, &state, &outputs, Some(&req.event));
                let value = serde_json::to_value(response)
                    .map_err(|err| SdkError::handler("serialization_error", err.to_string()))?;
                Ok(HandlerResponse::json(value))
            },
        )?
        .on_init(|rt: AdapterRuntime<HealthState>| async move {
            let state = rt.state_arc();
            refresh_live_paths(rt.ctx(), &state);
            let now = Utc::now();
            let outputs = {
                let live = state.live_paths.lock().clone();
                let mut reducer = state.reducer.lock();
                let mut outputs = vec![HealthOutput::BatterySummary(reducer.summary(now))];
                if let Some(audit) = reducer.audit(now, &live) {
                    outputs.push(audit);
                }
                outputs
            };
            emit_outputs(&rt, &state, &outputs, None);
            Ok(())
        })
        .on_run(|rt: AdapterRuntime<HealthState>| async move { run_observer_loop(rt).await })
        .on_run(|rt: AdapterRuntime<HealthState>| async move { run_evaluate_loop(rt).await })
        .build()?;

    Ok(Arc::new(app))
}

async fn run_observer_loop(rt: AdapterRuntime<HealthState>) -> SdkResult<()> {
    let state = rt.state_arc();
    let subscription = rt.subscribe_observer(
        "/**",
        SchemaPattern::Any,
        DeliveryClass::Latest {
            capacity: OBSERVER_CAPACITY,
        },
    )?;
    let own_prefix = state.owned_prefix.as_str().to_owned();
    let mut shutdown = rt.shutdown();

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            maybe_delivery = subscription.recv() => {
                let Some(Delivery { event, ack }) = maybe_delivery else {
                    break;
                };
                let is_own = event.path.as_str() == own_prefix
                    || event
                        .path
                        .as_str()
                        .strip_prefix(&own_prefix)
                        .is_some_and(|rest| rest.starts_with('/'));
                if !is_own && event.kind == EventKind::Fact {
                    let outputs = state.record_fact(&event);
                    emit_outputs(&rt, &state, &outputs, Some(&event));
                }
                if let Some(handle) = ack {
                    handle.ack();
                }
            }
        }
    }

    tracing::debug!("health observer loop stopped");
    Ok(())
}

async fn run_evaluate_loop(rt: AdapterRuntime<HealthState>) -> SdkResult<()> {
    let state = rt.state_arc();
    let interval = Duration::from_millis(state.config.evaluate_interval_ms.max(1));
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shutdown = rt.shutdown();

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let now = Utc::now();
                refresh_live_paths(rt.ctx(), &state);
                let outputs = state.evaluate_outputs(now);
                emit_outputs(&rt, &state, &outputs, None);
            }
        }
    }

    tracing::debug!("health evaluate loop stopped");
    Ok(())
}

fn refresh_live_paths(ctx: &AdapterContext, state: &HealthState) {
    let token = match ctx.mint_stream_token(
        GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Any,
        SESSION_TOKEN_TTL_SECS,
    ) {
        Ok(token) => token,
        Err(err) => {
            tracing::warn!(error = %err, "health could not mint a path-list token");
            return;
        }
    };
    let session = match ctx.open_session(&token) {
        Ok(session) => session,
        Err(err) => {
            tracing::warn!(error = %err, "health could not open a path-list session");
            return;
        }
    };
    match session.list_paths() {
        Ok(records) => {
            let paths = records
                .into_iter()
                .map(|record| record.primary_path.as_str().to_owned())
                .collect();
            state.replace_live_paths(paths);
        }
        Err(err) => {
            tracing::warn!(error = %err, "health could not list live paths");
        }
    }
}

fn emit_outputs(
    rt: &AdapterRuntime<HealthState>,
    state: &HealthState,
    outputs: &[HealthOutput],
    parent: Option<&Event>,
) {
    for output in outputs {
        let path = match output {
            HealthOutput::BatterySummary(_) => summary_thing_path(&state.owned_prefix),
            HealthOutput::BatteryAlert(_) => alert_thing_path(&state.owned_prefix),
            HealthOutput::Stale(_) => stale_thing_path(&state.owned_prefix),
            HealthOutput::Audit(_) => audit_thing_path(&state.owned_prefix),
            HealthOutput::TimeInState(_) => time_in_state_thing_path(&state.owned_prefix),
        };
        let Some(thing) = rt.thing(&path) else {
            tracing::warn!(path, "The home health device is not set up in the hub");
            continue;
        };
        let result = match output {
            HealthOutput::BatterySummary(payload) => emit_payload(&thing, parent, payload),
            HealthOutput::BatteryAlert(payload) => emit_payload(&thing, parent, payload),
            HealthOutput::Stale(payload) => emit_payload(&thing, parent, payload),
            HealthOutput::Audit(payload) => emit_payload(&thing, parent, payload),
            HealthOutput::TimeInState(payload) => emit_payload(&thing, parent, payload),
        };
        if let Err(err) = result {
            tracing::warn!(
                path,
                schema = output.schema_name(),
                error = %err,
                "Could not publish the home health reading"
            );
        }
    }
}

fn emit_payload<T: TypedSchema>(
    thing: &ThingHandle,
    parent: Option<&Event>,
    payload: &T,
) -> SdkResult<totem_adapter_sdk::totem_core::EventId> {
    match parent {
        Some(event) => thing.emit_typed_caused_by(event, payload),
        None => thing.emit_typed(payload),
    }
}

impl From<totem_adapter_sdk::totem_core::CoreError> for HealthError {
    fn from(err: totem_adapter_sdk::totem_core::CoreError) -> Self {
        HealthError::InvalidPath {
            path: "<owned_prefix>".to_owned(),
            reason: err.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_stable_and_children_safe() {
        let prefix = Path::new("/adapters/health").expect("prefix");
        assert_eq!(summary_thing_path(&prefix), SUMMARY_THING_PATH);
        assert_eq!(alert_thing_path(&prefix), ALERT_THING_PATH);
        assert_eq!(stale_thing_path(&prefix), STALE_THING_PATH);
        assert_eq!(audit_thing_path(&prefix), AUDIT_THING_PATH);
        assert_eq!(time_in_state_thing_path(&prefix), TIME_IN_STATE_THING_PATH);
        let no_slash = Path::new("/adapters/hygiene").expect("prefix");
        assert_eq!(child(&no_slash, "battery"), "/adapters/hygiene/battery");
    }
}
