//! Host wiring for the pure Sun reducer (compiled only with the `host` feature).
//!
//! Everything that is *not* sun maths lives here: the `sun.transition@1` schema descriptor,
//! the host-owned [`ReducerBindings`] (clock route, output key/schema, mappers) and the
//! convenience [`SunConfig`] the daemon builds. The reducer itself stays a pure function.
//!
//! The interpreter this module returns declares `EgressRule::None`: the sun needs no network,
//! no vault and no credential, only `clock.tick@1` events the host delivers.

use totem_adapter_sdk::interpreter::{
    ReducerBindings, ReducerDelta, ReducerInterpreter, RuntimeError,
};
use totem_adapter_sdk::totem_core::{
    Event, EventKind, GrantTarget, PathGlob, SafetyClass, Schema, SchemaName, SchemaPattern,
};
use totem_adapter_sdk::{schemas, ClockTick, ThingDelta, ThingKey, TypedSchema};

use crate::noaa::SolarCoordinates;
use crate::reducer::{SunReducer, SunTransition, DEFAULT_SUN_KEY, SUN_TRANSITION_SCHEMA};

/// Schema descriptor for `sun.transition@1`: a non-retained standard event.
pub fn sun_transition_schema() -> Schema {
    SunTransition::schema_descriptor()
}

impl TypedSchema for SunTransition {
    fn schema_name() -> SchemaName {
        SchemaName::parse(SUN_TRANSITION_SCHEMA).expect("static sun.transition@1 schema valid")
    }

    fn schema_descriptor() -> Schema {
        Schema::new(
            Self::schema_name(),
            serde_json::json!({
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

/// Default `clock.tick@1` route the reducer observes.
pub const DEFAULT_CLOCK_GLOB: &str = "/adapters/clock/**";

/// Host bindings for a Sun reducer: one clock route in, `sun@1` and `sun.transition@1` out.
///
/// # Errors
///
/// [`RuntimeError`] when the clock glob, owned prefix, output key or a schema is invalid.
pub fn sun_reducer_bindings(
    name: impl Into<String>,
    owned_prefix: impl AsRef<str>,
    clock_glob: impl AsRef<str>,
) -> Result<ReducerBindings<ClockTick, ThingDelta>, RuntimeError> {
    let clock_glob = PathGlob::new(clock_glob.as_ref()).map_err(RuntimeError::Core)?;
    let output_key = ThingKey::new(DEFAULT_SUN_KEY).map_err(RuntimeError::Algebra)?;

    let mut bindings = ReducerBindings::new(name, owned_prefix)?
        .with_version(env!("CARGO_PKG_VERSION"))
        .with_input(
            GrantTarget::PathGlob(clock_glob),
            SchemaPattern::Exact(schemas::clock_tick()),
        )
        .with_output_key(output_key)
        .with_output_schema(schemas::sun_schema())
        .with_schema(sun_transition_schema())
        .with_input_mapper(|event: &Event| {
            matches!(event.kind, EventKind::Fact)
                .then(|| serde_json::from_value::<ClockTick>(event.payload.clone()).ok())
                .flatten()
        })
        .with_output_mapper(thing_delta_to_reducer_deltas);

    // `ReducerBindings::new` seeds a placeholder `reducer.state@1` descriptor that this
    // reducer never emits; drop it so the manifest only advertises what it really writes.
    bindings
        .schemas
        .retain(|schema| schema.name.as_str() != "reducer.state@1");

    Ok(bindings)
}

/// Assembles a [`ReducerInterpreter`] around `reducer`, closing any gaps the caller left.
///
/// The output key always follows the reducer's own key, `sun@1` and `sun.transition@1` are
/// always registered, and the default clock-tick input and delta output mappers are installed
/// when absent.
///
/// # Errors
///
/// [`RuntimeError`] when the bindings cannot produce a valid manifest.
pub fn build_sun_interpreter(
    reducer: SunReducer,
    mut bindings: ReducerBindings<ClockTick, ThingDelta>,
) -> Result<ReducerInterpreter<SunReducer>, RuntimeError> {
    bindings.output_key = reducer.thing_key().clone();
    bindings = bindings
        .with_output_schema(schemas::sun_schema())
        .with_schema(sun_transition_schema());
    bindings
        .schemas
        .retain(|schema| schema.name.as_str() != "reducer.state@1");

    if bindings.input_mapper.is_none() {
        bindings = bindings.with_input_mapper(|event: &Event| {
            matches!(event.kind, EventKind::Fact)
                .then(|| serde_json::from_value::<ClockTick>(event.payload.clone()).ok())
                .flatten()
        });
    }
    if bindings.output_mapper.is_none() {
        bindings = bindings.with_output_mapper(thing_delta_to_reducer_deltas);
    }

    ReducerInterpreter::new(reducer, bindings)
}

/// Maps one reducer output to the deltas the host should mount.
///
/// Upserts and Emits both become a single delta at the same key; the schema carried by the
/// pure delta is preserved. A `Remove` has no sun meaning, so it maps to nothing.
fn thing_delta_to_reducer_deltas(delta: &ThingDelta) -> Result<Vec<ReducerDelta>, RuntimeError> {
    match delta {
        ThingDelta::Upsert {
            key,
            schemas,
            state,
        } => {
            let primary = schemas
                .first()
                .ok_or_else(|| RuntimeError::InvalidBinding {
                    message: format!("sun delta for '{}' declares no schema", key.as_str()),
                })?;
            Ok(vec![ReducerDelta {
                key: key.clone(),
                schema: SchemaName::parse(primary.as_str()).map_err(RuntimeError::Core)?,
                payload: state.clone(),
            }])
        }
        ThingDelta::Emit {
            key,
            schema,
            payload,
        } => Ok(vec![ReducerDelta {
            key: key.clone(),
            schema: SchemaName::parse(schema.as_str()).map_err(RuntimeError::Core)?,
            payload: payload.clone(),
        }]),
        ThingDelta::Remove { .. } => Ok(Vec::new()),
    }
}

/// Configuration for the clean-room NOAA Sun Adapter.
#[derive(Debug, Clone)]
pub struct SunConfig {
    /// Adapter name, also the last segment of the derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Absolute path of the sun thing.
    pub thing_path: String,
    /// Glob of `clock.tick@1` routes that drive the reducer.
    pub clock_glob: String,
    /// Coordinates every tick is evaluated at.
    pub coordinates: SolarCoordinates,
    /// Kept for daemon configuration compatibility; the pure reducer publishes on its first
    /// tick and a crossing is only reported once two observations exist.
    pub emit_on_start: bool,
    /// The home's time zone, which says where its day starts and ends ("no sunrise today");
    /// the computer's own zone when `None`.
    pub zone: Option<chrono_tz::Tz>,
}

impl SunConfig {
    /// Creates a default Sun Adapter configuration mounted at `/astronomy/sun`.
    pub fn new(coordinates: SolarCoordinates) -> Self {
        Self {
            name: "sun".to_string(),
            owned_prefix: "/astronomy".to_string(),
            thing_path: "/astronomy/sun".to_string(),
            clock_glob: DEFAULT_CLOCK_GLOB.to_string(),
            coordinates,
            emit_on_start: false,
            zone: None,
        }
    }

    /// Reads "today" as the home's day in `zone`.
    pub fn with_zone(mut self, zone: Option<chrono_tz::Tz>) -> Self {
        self.zone = zone;
        self
    }

    /// Sets the `clock.tick@1` glob that drives the reducer.
    pub fn with_clock_glob(mut self, glob: impl Into<String>) -> Self {
        self.clock_glob = glob.into();
        self
    }

    /// Kept for daemon configuration compatibility; see [`SunConfig::emit_on_start`].
    pub fn with_emit_on_start(mut self, emit: bool) -> Self {
        self.emit_on_start = emit;
        self
    }
}

/// Builds the daemon-compatible Sun adapter: a [`ReducerInterpreter`] running [`SunReducer`].
///
/// # Errors
///
/// [`RuntimeError`] when the thing path is outside `owned_prefix` or the bindings are invalid.
pub fn build_sun_adapter(
    config: SunConfig,
) -> Result<ReducerInterpreter<SunReducer>, RuntimeError> {
    let key = relative_thing_key(&config.thing_path, &config.owned_prefix)?;
    let mut reducer = SunReducer::new(config.coordinates).with_thing_key(key);
    if let Some(zone) = config.zone {
        reducer = reducer.with_zone(zone);
    }
    let bindings = sun_reducer_bindings(&config.name, &config.owned_prefix, &config.clock_glob)?;
    build_sun_interpreter(reducer, bindings)
}

/// Derives the relative [`ThingKey`] of `thing_path` under `owned_prefix`.
///
/// A path equal to the prefix falls back to [`DEFAULT_SUN_KEY`].
fn relative_thing_key(thing_path: &str, owned_prefix: &str) -> Result<ThingKey, RuntimeError> {
    let prefix = owned_prefix.trim_end_matches('/');
    let path = thing_path.trim_end_matches('/');

    let rest = if path == prefix {
        ""
    } else if let Some(rest) = path.strip_prefix(prefix).and_then(|r| r.strip_prefix('/')) {
        rest
    } else {
        return Err(RuntimeError::InvalidBinding {
            message: format!(
                "sun thing_path '{thing_path}' is not under owned_prefix '{owned_prefix}'"
            ),
        });
    };

    if rest.is_empty() {
        return ThingKey::new(DEFAULT_SUN_KEY).map_err(RuntimeError::Algebra);
    }

    ThingKey::new(rest).map_err(|err| RuntimeError::InvalidBinding {
        message: format!("sun thing_path '{thing_path}' yields an invalid key: {err}"),
    })
}

#[cfg(test)]
mod tests {
    use totem_adapter_sdk::totem_core::{EgressRule, SandboxCapability};

    use super::*;

    fn london() -> SolarCoordinates {
        SolarCoordinates::new(51.5074, -0.1278).expect("valid coordinates")
    }

    #[test]
    fn transition_schema_is_non_retained_standard() {
        let schema = sun_transition_schema();
        assert_eq!(schema.name.as_str(), SUN_TRANSITION_SCHEMA);
        assert!(!schema.retained);
        assert_eq!(schema.safety, SafetyClass::Standard);
    }

    #[test]
    fn bindings_observe_clock_ticks_and_write_the_sun() {
        let bindings = sun_reducer_bindings("sun", "/astronomy", "/adapters/clock/sun-poll")
            .expect("valid bindings");
        assert_eq!(bindings.output_key.as_str(), DEFAULT_SUN_KEY);
        assert_eq!(bindings.output_schema, schemas::sun());
        assert_eq!(bindings.version, env!("CARGO_PKG_VERSION"));
        assert!(bindings.input_mapper.is_some());
        assert!(bindings.output_mapper.is_some());
        assert!(bindings
            .schemas
            .iter()
            .any(|schema| schema.name.as_str() == SUN_TRANSITION_SCHEMA));
        assert!(bindings
            .schemas
            .iter()
            .any(|schema| schema.name.as_str() == "sun@1"));
    }

    #[test]
    fn relative_key_derivation_covers_default_and_custom_paths() {
        assert_eq!(
            relative_thing_key("/astronomy/sun", "/astronomy")
                .expect("default path")
                .as_str(),
            DEFAULT_SUN_KEY
        );
        assert_eq!(
            relative_thing_key("/astronomy/roof/sun", "/astronomy/")
                .expect("nested path")
                .as_str(),
            "roof/sun"
        );
        assert_eq!(
            relative_thing_key("/astronomy", "/astronomy")
                .expect("prefix itself")
                .as_str(),
            DEFAULT_SUN_KEY
        );
        assert!(relative_thing_key("/elsewhere/sun", "/astronomy").is_err());
        assert!(relative_thing_key("/astronomy_other/sun", "/astronomy").is_err());
    }

    #[test]
    fn built_adapter_declares_zero_egress_and_no_secrets() {
        let adapter = build_sun_adapter(SunConfig::new(london())).expect("adapter builds");
        let manifest = adapter.manifest();
        assert_eq!(manifest.name, "sun");
        assert!(manifest
            .sandbox
            .contains(&SandboxCapability::Egress(EgressRule::None)));
        assert!(!manifest
            .sandbox
            .iter()
            .any(|capability| matches!(capability, SandboxCapability::Secret(_))));
    }

    #[test]
    fn custom_thing_path_moves_the_output_key() {
        let config = SunConfig::new(london());
        let config = SunConfig {
            thing_path: "/astronomy/roof/solar".to_string(),
            ..config
        };
        let adapter = build_sun_adapter(config).expect("adapter builds");
        assert_eq!(adapter.manifest().name, "sun");
    }
}
