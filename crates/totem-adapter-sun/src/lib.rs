//! `totem-adapter-sun`: Clean-room pure-Rust NOAA solar position and sunrise/sunset Adapter.
//!
//! Built strictly on `totem-adapter-sdk` (`AdapterApp`, `ThingHandle`, `SunPosition`,
//! `run_clock_poller`) with `EgressRule::None` (zero network access).
//!
//! Subscribes to `clock.tick@1` events, computes the exact NOAA solar elevation,
//! azimuth, horizon state, and next sunrise/sunset timestamps, and emits:
//! - `sun@1` ([`totem_adapter_sdk::SunPosition`]) on every tick
//! - `sun.transition@1` ([`SunTransition`]) whenever the sun crosses the horizon
//!   (`sunrise` or `sunset`).

pub mod noaa;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::{
    run_clock_poller, schemas, AdapterApp, SdkResult, SunPosition, TypedSchema,
};

pub use noaa::{compute_solar_position, julian_day, sunrise_sunset_for_date, SolarCoordinates};

/// Canonical schema name for horizon transition events (`sun.transition@1`).
pub const SUN_TRANSITION_SCHEMA: &str = "sun.transition@1";

/// Direction of a solar horizon crossing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SolarTransitionKind {
    Sunrise,
    Sunset,
}

/// Payload for `sun.transition@1` emitted when `above_horizon` flips between ticks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SunTransition {
    pub transition: SolarTransitionKind,
    pub elevation: f64,
    pub azimuth: f64,
    pub occurred_at: DateTime<Utc>,
}

impl TypedSchema for SunTransition {
    fn schema_name() -> SchemaName {
        SchemaName::parse(SUN_TRANSITION_SCHEMA).expect("static sun.transition@1 schema valid")
    }

    fn schema_descriptor() -> Schema {
        Schema::new(
            Self::schema_name(),
            json!({
                "type": "object",
                "required": ["transition", "elevation", "azimuth", "occurred_at"],
                "properties": {
                    "transition": { "type": "string", "enum": ["sunrise", "sunset"] },
                    "elevation": { "type": "number" },
                    "azimuth": { "type": "number" },
                    "occurred_at": { "type": "string", "format": "date-time" }
                }
            }),
        )
        .with_retained(false)
        .with_safety(SafetyClass::Standard)
        .with_description("Solar horizon crossing event (sunrise or sunset)")
    }
}

/// Source of UTC timestamps evaluated by the Sun Adapter on each `clock.tick@1`.
#[derive(Clone, Default)]
pub enum SunTimeSource {
    /// Uses `tick.emitted_at` from each incoming `clock.tick@1` event (default, deterministic).
    #[default]
    TickTimestamp,
    /// Uses wall-clock `Utc::now()`.
    SystemUtc,
    /// Uses a caller-supplied injectable UTC clock closure (ideal for replay/testing).
    Custom(Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>),
}

impl SunTimeSource {
    fn resolve(&self, tick_time: DateTime<Utc>) -> DateTime<Utc> {
        match self {
            Self::TickTimestamp => tick_time,
            Self::SystemUtc => Utc::now(),
            Self::Custom(f) => f(),
        }
    }
}

/// Configuration for the clean-room NOAA Sun Adapter.
#[derive(Clone)]
pub struct SunConfig {
    pub name: String,
    pub owned_prefix: String,
    pub thing_path: String,
    pub clock_glob: String,
    pub coordinates: SolarCoordinates,
    pub emit_on_start: bool,
    pub time_source: SunTimeSource,
}

impl SunConfig {
    /// Creates a default Sun Adapter configuration mounted at `/astronomy/sun`.
    pub fn new(coordinates: SolarCoordinates) -> Self {
        Self {
            name: "sun".to_string(),
            owned_prefix: "/astronomy".to_string(),
            thing_path: "/astronomy/sun".to_string(),
            clock_glob: "/adapters/clock/**".to_string(),
            coordinates,
            emit_on_start: false,
            time_source: SunTimeSource::TickTimestamp,
        }
    }

    pub fn with_clock_glob(mut self, glob: impl Into<String>) -> Self {
        self.clock_glob = glob.into();
        self
    }

    pub fn with_emit_on_start(mut self, emit: bool) -> Self {
        self.emit_on_start = emit;
        self
    }

    pub fn with_time_source(mut self, source: SunTimeSource) -> Self {
        self.time_source = source;
        self
    }
}

/// Builds a runnable [`AdapterApp`] implementing the zero-network NOAA Sun Adapter.
pub fn build_sun_adapter(config: SunConfig) -> SdkResult<AdapterApp> {
    let coords = config.coordinates;
    let thing_path = config.thing_path.clone();
    let clock_glob = config.clock_glob.clone();
    let emit_on_start = config.emit_on_start;
    let time_source = config.time_source.clone();

    AdapterApp::builder(&config.name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .egress_none()
        .emit_typed_schema::<SunPosition>()
        .emit_typed_schema::<SunTransition>()
        .allow_clock_ticks()
        .mount_thing(
            &config.thing_path,
            vec![schemas::sun(), SunTransition::schema_name()],
            Vec::new(),
        )?
        .on_run(move |rt| {
            let thing_path = thing_path.clone();
            let clock_glob = clock_glob.clone();
            let time_source = time_source.clone();
            async move {
                let Some(sun_thing) = rt.thing(&thing_path) else {
                    return Ok(());
                };

                let mut prev_above_horizon: Option<bool> = None;

                if emit_on_start {
                    let now = time_source.resolve(Utc::now());
                    let pos = compute_solar_position(coords, now);
                    prev_above_horizon = Some(pos.above_horizon);
                    let _ = sun_thing.emit_typed(&pos);
                }

                run_clock_poller(&rt, &clock_glob, move |tick, tick_event| {
                    let sun_thing = sun_thing.clone();
                    let eval_time = time_source.resolve(tick.emitted_at);
                    let pos = compute_solar_position(coords, eval_time);
                    let transition = match prev_above_horizon {
                        Some(true) if !pos.above_horizon => Some(SolarTransitionKind::Sunset),
                        Some(false) if pos.above_horizon => Some(SolarTransitionKind::Sunrise),
                        _ => None,
                    };
                    prev_above_horizon = Some(pos.above_horizon);

                    async move {
                        sun_thing.emit_typed_caused_by(&tick_event, &pos)?;
                        if let Some(kind) = transition {
                            let tr = SunTransition {
                                transition: kind,
                                elevation: pos.elevation,
                                azimuth: pos.azimuth,
                                occurred_at: eval_time,
                            };
                            sun_thing.emit_typed_caused_by(&tick_event, &tr)?;
                        }
                        Ok(())
                    }
                })
                .await
            }
        })
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::time::Duration;
    use totem_adapter_sdk::totem_core::{Adapter, EgressRule, SandboxCapability};
    use totem_adapter_sdk::{ClockTick, TestHarness};

    #[tokio::test]
    async fn sun_adapter_emits_sun_position_and_sunset_transition_with_zero_network() {
        let harness = TestHarness::new();
        let coords = SolarCoordinates::new(51.5074, -0.1278).unwrap();
        let app = Arc::new(build_sun_adapter(SunConfig::new(coords)).unwrap());

        // Verify zero network egress in manifest.
        assert!(app
            .manifest()
            .sandbox
            .contains(&SandboxCapability::Egress(EgressRule::None)));

        harness.mount_app(app).await.unwrap();

        harness
            .register_thing("/adapters/clock/sun-poll", vec![schemas::clock_tick()], vec![])
            .unwrap();

        let emit_tick = |seq: u64, at: DateTime<Utc>| {
            let tick = ClockTick {
                schedule: "sun-poll".to_string(),
                interval_ms: 60_000,
                sequence: seq,
                emitted_at: at,
            };
            harness
                .emit(
                    "/adapters/clock/sun-poll",
                    schemas::clock_tick(),
                    serde_json::to_value(&tick).unwrap(),
                )
                .unwrap();
        };

        // 1. Midday: sun above horizon.
        emit_tick(1, Utc.with_ymd_and_hms(2026, 6, 21, 12, 0, 0).unwrap());
        let midday_ev = harness
            .next_fact_matching("/astronomy/sun", schemas::sun(), Duration::from_secs(1))
            .await
            .unwrap();
        let midday: SunPosition = serde_json::from_value(midday_ev.payload).unwrap();
        assert!(midday.above_horizon);
        assert!(midday.elevation > 60.0);

        // 2. After sunset: sun below horizon -> emits sun@1 + sun.transition@1 (sunset).
        emit_tick(2, Utc.with_ymd_and_hms(2026, 6, 21, 21, 0, 0).unwrap());
        let dusk_ev = harness
            .next_fact_matching("/astronomy/sun", schemas::sun(), Duration::from_secs(1))
            .await
            .unwrap();
        let dusk: SunPosition = serde_json::from_value(dusk_ev.payload).unwrap();
        assert!(!dusk.above_horizon);

        let trans_ev = harness
            .next_fact_matching(
                "/astronomy/sun",
                SunTransition::schema_name(),
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        let trans: SunTransition = serde_json::from_value(trans_ev.payload).unwrap();
        assert_eq!(trans.transition, SolarTransitionKind::Sunset);
    }
}
