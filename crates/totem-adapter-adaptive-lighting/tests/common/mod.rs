//! Shared scaffolding for the Adaptive Lighting end-to-end tests.

#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{json, Value};
use totem_adapter_sdk::schemas::{
    self, brightness, color_temp, switch, BrightnessState, ColorTempState, SunPosition, SwitchState,
};
use totem_adapter_sdk::totem_core::{Event, Path, PrincipalId, SchemaName, SchemaPattern};
use totem_adapter_sdk::{
    AdapterApp, HandlerResponse, RequestContext, SdkError, SdkResult, TestHarness,
};

/// How long an end-to-end assertion waits.
pub const WAIT: Duration = Duration::from_secs(3);

/// One Request a stub light owner answered.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedRequest {
    /// Path the Request targeted.
    pub path: String,
    /// Schema tag the Request used.
    pub schema: String,
    /// Raw Request payload.
    pub payload: Value,
}

/// Shared record of every Request a stub light owner answered.
#[derive(Debug, Clone, Default)]
pub struct StubLightState {
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl StubLightState {
    /// Returns every recorded Request in arrival order.
    pub fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests.lock().clone()
    }

    /// Returns how many Requests targeted `path` with `schema`.
    pub fn count(&self, path: &str, schema: &str) -> usize {
        self.requests
            .lock()
            .iter()
            .filter(|request| request.path == path && request.schema == schema)
            .count()
    }

    /// Returns the payloads of every Request targeting `path` with `schema`.
    pub fn payloads(&self, path: &str, schema: &str) -> Vec<Value> {
        self.requests
            .lock()
            .iter()
            .filter(|request| request.path == path && request.schema == schema)
            .map(|request| request.payload.clone())
            .collect()
    }

    /// Waits until at least `count` Requests for `(path, schema)` were recorded.
    pub async fn wait_for(&self, path: &str, schema: &str, count: usize) -> Vec<RecordedRequest> {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let matching: Vec<RecordedRequest> = self
                .requests
                .lock()
                .iter()
                .filter(|request| request.path == path && request.schema == schema)
                .cloned()
                .collect();
            if matching.len() >= count {
                return matching;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "expected at least {count} {schema} Requests on {path}, saw {}: {:?}",
                    matching.len(),
                    self.recorded()
                );
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Waits for one Request whose payload satisfies `predicate`.
    pub async fn wait_for_where<F>(&self, path: &str, schema: &str, predicate: F) -> Value
    where
        F: Fn(&Value) -> bool,
    {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let found = self
                .requests
                .lock()
                .iter()
                .filter(|request| request.path == path && request.schema == schema)
                .map(|request| request.payload.clone())
                .find(|payload| predicate(payload));
            if let Some(payload) = found {
                return payload;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "no {schema} Request on {path} satisfied the predicate; saw {:?}",
                    self.recorded()
                );
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// A stub light owner: it owns `prefix/**`, answers the three actuation schemas by echoing
/// them back as Facts, and records every Request so a test can inspect what was asked.
///
/// # Errors
///
/// [`SdkError`] when the SDK rejects a mount or a handler route.
pub fn stub_lights(
    name: &str,
    prefix: &str,
    lights: &[&str],
) -> SdkResult<(Arc<AdapterApp>, StubLightState, PrincipalId)> {
    let principal = PrincipalId::new(format!("/adapters/{name}"))?;
    let mut builder = AdapterApp::builder(name, prefix)?.egress_none();
    for light in lights {
        builder = builder.mount_thing(
            light,
            vec![switch(), brightness(), color_temp()],
            vec![switch(), brightness(), color_temp()],
        )?;
    }

    let state = StubLightState::default();

    let recorder = state.clone();
    builder = builder.on_request_json(
        format!("{prefix}/**"),
        SchemaPattern::Exact(switch()),
        move |request: RequestContext<()>| {
            let recorder = recorder.clone();
            async move {
                let on = request
                    .payload()
                    .get("on")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| {
                        SdkError::handler("invalid_payload", "switch@1 requires a boolean 'on'")
                    })?;
                recorder.record(&request);
                let fact = SwitchState { on };
                request.emit_typed_fact_caused_by(&fact)?;
                HandlerResponse::typed(&fact)
            }
        },
    )?;

    let recorder = state.clone();
    builder = builder.on_request_json(
        format!("{prefix}/**"),
        SchemaPattern::Exact(brightness()),
        move |request: RequestContext<()>| {
            let recorder = recorder.clone();
            async move {
                let level = request
                    .payload()
                    .get("level")
                    .and_then(Value::as_f64)
                    .filter(|level| level.is_finite())
                    .map(|level| level.clamp(0.0, 1.0))
                    .ok_or_else(|| {
                        SdkError::handler(
                            "invalid_payload",
                            "brightness@1 requires a finite 'level'",
                        )
                    })?;
                recorder.record(&request);
                let fact = BrightnessState { level };
                request.emit_typed_fact_caused_by(&fact)?;
                HandlerResponse::typed(&fact)
            }
        },
    )?;

    let recorder = state.clone();
    builder = builder.on_request_json(
        format!("{prefix}/**"),
        SchemaPattern::Exact(color_temp()),
        move |request: RequestContext<()>| {
            let recorder = recorder.clone();
            async move {
                let kelvin = request
                    .payload()
                    .get("kelvin")
                    .and_then(Value::as_u64)
                    .and_then(|kelvin| u32::try_from(kelvin).ok())
                    .filter(|kelvin| (1_000..=20_000).contains(kelvin))
                    .ok_or_else(|| {
                        SdkError::handler(
                            "invalid_payload",
                            "color_temp@1 requires a Kelvin value in 1000..=20000",
                        )
                    })?;
                recorder.record(&request);
                let fact = ColorTempState {
                    kelvin,
                    mireds: None,
                };
                request.emit_typed_fact_caused_by(&fact)?;
                HandlerResponse::typed(&fact)
            }
        },
    )?;

    Ok((Arc::new(builder.build()?), state, principal))
}

impl StubLightState {
    fn record(&self, request: &RequestContext<()>) {
        self.requests.lock().push(RecordedRequest {
            path: request.path().as_str().to_owned(),
            schema: request.schema().as_str().to_owned(),
            payload: request.payload().clone(),
        });
    }
}

/// Emits one `sun@1` Fact on a freshly registered astronomy Thing.
///
/// # Errors
///
/// [`SdkError`] when the path or payload is invalid.
pub fn emit_sun(
    harness: &TestHarness,
    path: &str,
    elevation: f64,
    above_horizon: bool,
) -> SdkResult<()> {
    let parsed = Path::new(path)?;
    if harness.bus().paths().resolve(&parsed).is_none() {
        harness.register_thing(path, vec![schemas::sun()], Vec::new())?;
    }
    let sun = SunPosition {
        elevation,
        azimuth: 180.0,
        above_horizon,
        next_rising: None,
        next_setting: None,
    };
    harness.emit(path, schemas::sun(), serde_json::to_value(&sun)?)?;
    Ok(())
}

/// Emits one `clock.tick@1` Fact with a deterministic sequence.
///
/// # Errors
///
/// [`SdkError`] when the path is invalid.
pub fn emit_tick(harness: &TestHarness, path: &str, sequence: u64) -> SdkResult<()> {
    harness.emit_clock_tick(path, "adaptive-lighting-test", sequence)?;
    Ok(())
}

/// Emits a light state Fact as the stub owner.
///
/// # Errors
///
/// [`SdkError`] when the path is not mounted or the payload is invalid.
pub fn light_fact(
    harness: &TestHarness,
    principal: &PrincipalId,
    path: &str,
    schema: SchemaName,
    payload: Value,
) -> SdkResult<()> {
    harness.emit_as(principal, path, schema, payload)?;
    Ok(())
}

/// Awaits one Fact matching `path` and `schema` whose payload satisfies `predicate`.
pub async fn fact_where<F>(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    predicate: F,
) -> Event
where
    F: Fn(&Value) -> bool,
{
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            panic!("no {schema} Fact on {path} matched the predicate within {WAIT:?}");
        }
        match harness
            .next_fact_matching(path, schema.clone(), remaining)
            .await
        {
            Ok(event) => {
                if predicate(&event.payload) {
                    return event;
                }
            }
            Err(error) => panic!("no {schema} Fact on {path} matched the predicate: {error}"),
        }
    }
}

/// Returns the current retained payload for `(path, schema)`, if any.
pub fn retained(harness: &TestHarness, path: &str, schema: &SchemaName) -> Option<Value> {
    let parsed = Path::new(path).ok()?;
    let thing_id = harness.bus().paths().resolve(&parsed)?;
    harness
        .bus()
        .retained_event(thing_id, schema)
        .map(|event| event.payload)
}

/// Builds the standard two-light configuration used by the tests.
///
/// # Examples
///
/// ```
/// use totem_adapter_adaptive_lighting::config::{
///     AdaptiveLightingConfig, LightConfig, ZoneConfig,
/// };
///
/// let config = AdaptiveLightingConfig::new("/adaptive").with_zone(ZoneConfig::new(
///     "living",
///     vec![LightConfig::new("/lights/lamp_a")],
/// ));
/// assert!(config.validate().is_ok());
/// ```
pub fn config() -> totem_adapter_adaptive_lighting::AdaptiveLightingConfig {
    use totem_adapter_adaptive_lighting::{LightConfig, ZoneConfig};
    totem_adapter_adaptive_lighting::AdaptiveLightingConfig::new("/adaptive").with_zone(
        ZoneConfig::new(
            "living",
            vec![
                LightConfig::new("/lights/lamp_a"),
                LightConfig::new("/lights/lamp_b"),
            ],
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_helpers_are_well_formed() {
        assert_eq!(json!({ "level": 0.5 })["level"], json!(0.5));
    }
}
