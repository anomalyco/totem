//! Capability-injecting interpreter for a pure reducer.
//!
//! A [`PureReducer`](crate::pure::PureReducer) is the smallest adapter shape: an input and a
//! state go in, a new state and zero or more outputs come out. Everything else is host work,
//! and this type does it: it subscribes to a route, turns each delivered [`Event`] into the
//! reducer's input, mounts the output Thing, converts outputs into deltas, emits them causally
//! linked to the input, and keeps state in one local variable.
//!
//! Inputs default to the whole [`Event`] (`type Input = Event`). Set
//! [`ReducerBindings::with_input_mapper`] to project a payload instead. Outputs default to
//! their JSON form at the configured key and schema; [`ReducerBindings::with_output_mapper`]
//! overrides that when one output must fan out to several Things.

use std::any::TypeId;
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use tokio::sync::watch;

use crate::pure::{AlgebraError, PureReducer, SchemaTag, ThingDelta};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, EgressRule, Event, PrincipalId,
    Provenance, RouteFilter,
};

use super::bindings::{ReducerBindings, ReducerDelta};
use super::diff::DiffEngine;
use super::error::RuntimeError;
use super::manifest::{adapter_ack_schema, adapter_error_schema, build_manifest, ManifestSpec};

const READY_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs a [`PureReducer`] as a standard [`totem_core::Adapter`].
pub struct ReducerInterpreter<R: PureReducer> {
    reducer: R,
    bindings: ReducerBindings<R::Input, R::Output>,
    manifest: AdapterManifest,
    principal: PrincipalId,
    ready_tx: watch::Sender<bool>,
}

impl<R> ReducerInterpreter<R>
where
    R: PureReducer,
    R::Output: Serialize,
{
    /// Assembles and validates the manifest; no subscription exists until [`Adapter::run`].
    pub fn new(
        reducer: R,
        bindings: ReducerBindings<R::Input, R::Output>,
    ) -> Result<Self, RuntimeError> {
        if bindings.input_mapper.is_none() && TypeId::of::<R::Input>() != TypeId::of::<Event>() {
            return Err(RuntimeError::invalid_binding(
                "ReducerBindings requires with_input_mapper when R::Input is not Event".to_string(),
            ));
        }

        let manifest = build_manifest(ManifestSpec {
            name: &bindings.name,
            version: &bindings.version,
            owned_prefix: &bindings.owned_prefix,
            schemas: &bindings.schemas,
            command_schema: None,
            auth: None,
            additional_auth: &[],
            clock_glob: None,
            input_route: Some((&bindings.input_target, &bindings.input_schema)),
            egress: EgressRule::None,
        })?;
        let principal = manifest.principal.clone();
        let (ready_tx, _) = watch::channel(false);

        Ok(Self {
            reducer,
            bindings,
            manifest,
            principal,
            ready_tx,
        })
    }

    /// Returns the manifest the host will install in the supervisor.
    pub fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    /// Waits until schemas are registered, the output Thing is mounted and the input route
    /// is live.
    pub async fn wait_ready(&self) -> Result<(), RuntimeError> {
        let mut rx = self.ready_tx.subscribe();
        if *rx.borrow() {
            return Ok(());
        }
        let waited = tokio::time::timeout(READY_TIMEOUT, rx.wait_for(|ready| *ready))
            .await
            .map_err(|_| {
                RuntimeError::transport(format!(
                    "adapter '{}' did not become ready within {READY_TIMEOUT:?}",
                    self.bindings.name
                ))
            })?;
        waited.map_err(|_| {
            RuntimeError::transport(format!(
                "adapter '{}' stopped before becoming ready",
                self.bindings.name
            ))
        })?;
        Ok(())
    }

    async fn drive(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), RuntimeError> {
        for schema in &self.bindings.schemas {
            match ctx.register_schema(schema.clone()) {
                Ok(()) => {}
                Err(CoreError::Denied(message))
                    if schema.safety == totem_core::SafetyClass::Critical =>
                {
                    tracing::warn!(
                        adapter = %self.bindings.name,
                        schema = %schema.name,
                        reason = %message,
                        "schema registration deferred; assuming the host already registered it"
                    );
                }
                Err(err) => return Err(err.into()),
            }
        }
        for builtin in [adapter_ack_schema(), adapter_error_schema()] {
            match ctx.register_schema(builtin) {
                Ok(()) | Err(CoreError::SchemaConflict(_)) => {}
                Err(err) => return Err(err.into()),
            }
        }

        let allowed_emitted = self.bindings.schemas.iter().map(|s| s.name.clone());
        let mut diff = DiffEngine::new(
            self.bindings.owned_prefix.clone(),
            allowed_emitted,
            Vec::new(),
            None,
        );
        let initial = vec![(
            self.bindings.output_key.clone(),
            vec![SchemaTag::new(self.bindings.output_schema.as_str())
                .map_err(RuntimeError::Algebra)?],
        )];
        diff.mount_initial(&ctx, &initial)?;

        let filter = RouteFilter::new(
            self.bindings.input_target.clone(),
            self.bindings.input_schema.clone(),
        )
        .with_retained(false);
        let subscription = ctx.subscribe_observer(filter, self.bindings.delivery);

        self.ready_tx.send_replace(true);
        if *shutdown.borrow() {
            return Ok(());
        }

        let mut state = R::State::default();
        // H2: Sticky provenance accumulated across all folded inputs so `llm_derived` and
        // `tainted_by_external` folded into reducer state can never be laundered by a clean tick.
        let mut sticky_provenance = Provenance::from_origin(self.bindings.origin);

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
                delivery = subscription.recv() => {
                    let Some(delivery) = delivery else {
                        break;
                    };
                    let event = delivery.event;
                    let Some(input) = self.map_input(&event) else {
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                        continue;
                    };

                    // Monotonically fold the triggering event's provenance into sticky state.
                    sticky_provenance = sticky_provenance.merge_parent(&event.provenance);
                    let (next, outputs) = self.reducer.step(&state, input);
                    state = next;

                    if !outputs.is_empty() && event.causality.hop_count > 0 {
                        match self.map_outputs(&outputs) {
                            Ok(deltas) => {
                                let report = diff.apply(
                                    &ctx,
                                    &deltas,
                                    &self.principal,
                                    self.bindings.origin,
                                    Some(&event),
                                    Some(sticky_provenance),
                                );
                                for err in &report.errors {
                                    tracing::warn!(
                                        adapter = %self.bindings.name,
                                        error = %err,
                                        "reducer output emit failed; continuing"
                                    );
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    adapter = %self.bindings.name,
                                    error = %err,
                                    "reducer output mapping failed; continuing"
                                );
                            }
                        }
                    } else if !outputs.is_empty() {
                        tracing::warn!(
                            adapter = %self.bindings.name,
                            "skipping reducer outputs for hop-exhausted input event"
                        );
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }

        Ok(())
    }

    fn map_input(&self, event: &Event) -> Option<R::Input> {
        match &self.bindings.input_mapper {
            Some(mapper) => mapper(event),
            None => downcast_input(event),
        }
    }

    fn map_outputs(&self, outputs: &[R::Output]) -> Result<Vec<ThingDelta>, RuntimeError> {
        let mut deltas = Vec::new();
        for output in outputs {
            let mapped = match &self.bindings.output_mapper {
                Some(mapper) => mapper(output)?,
                None => vec![self.default_delta(output)?],
            };
            for ReducerDelta {
                key,
                schema,
                payload,
            } in mapped
            {
                let tag = SchemaTag::new(schema.as_str()).map_err(RuntimeError::Algebra)?;
                deltas.push(ThingDelta::Upsert {
                    key,
                    schemas: vec![tag],
                    state: payload,
                });
            }
        }
        Ok(deltas)
    }

    fn default_delta(&self, output: &R::Output) -> Result<ReducerDelta, RuntimeError> {
        let payload = serde_json::to_value(output).map_err(|err| AlgebraError::Encode {
            message: err.to_string(),
        })?;
        Ok(ReducerDelta {
            key: self.bindings.output_key.clone(),
            schema: self.bindings.output_schema.clone(),
            payload,
        })
    }
}

#[async_trait]
impl<R> Adapter for ReducerInterpreter<R>
where
    R: PureReducer,
    R::Output: Serialize,
{
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        self.drive(ctx, shutdown)
            .await
            .map_err(RuntimeError::into_core)
    }
}

/// Treats the whole event as the reducer input when `Input = Event`.
fn downcast_input<I>(event: &Event) -> Option<I>
where
    I: Send + Sync + 'static,
{
    let boxed: Box<dyn std::any::Any + Send + Sync> = Box::new(event.clone());
    boxed.downcast::<I>().ok().map(|input| *input)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use crate::testing::TestHarness;
    use serde_json::json;
    use totem_core::{Origin, SchemaName, ThingId};

    use super::*;

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    struct SumState {
        total: i64,
    }

    struct SumReducer;

    impl PureReducer for SumReducer {
        type State = SumState;
        type Input = Event;
        type Output = i64;

        fn step(
            &self,
            state: &Self::State,
            input: Self::Input,
        ) -> (Self::State, Vec<Self::Output>) {
            let increment = input
                .payload
                .get("sequence")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0);
            let total = state.total.saturating_add(increment);
            (SumState { total }, vec![total])
        }
    }

    #[tokio::test]
    async fn reducer_turns_bus_events_into_causal_outputs() {
        let harness = TestHarness::new();
        let bindings = ReducerBindings::new("sum", "/sum").expect("bindings");
        let output_schema = bindings.output_schema.clone();
        let interpreter =
            Arc::new(ReducerInterpreter::new(SumReducer, bindings).expect("interpreter"));
        harness
            .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        interpreter.wait_ready().await.expect("ready");

        let first_tick = harness
            .emit_clock_tick("/adapters/clock/sum", "sum", 1)
            .expect("tick");

        let first = harness
            .next_fact_matching("/sum/state", output_schema.clone(), Duration::from_secs(5))
            .await
            .expect("first output");
        assert_eq!(first.payload, json!(1));
        assert_eq!(first.causality.caused_by, Some(first_tick));

        harness
            .emit_clock_tick("/adapters/clock/sum", "sum", 1)
            .expect("tick");
        let second = harness
            .next_fact_matching("/sum/state", output_schema, Duration::from_secs(5))
            .await
            .expect("second output");
        assert_eq!(second.payload, json!(2));
    }

    #[tokio::test]
    async fn reducer_preserves_sticky_llm_and_external_provenance_across_clean_ticks() {
        let harness = TestHarness::new();
        let input_schema = SchemaName::parse("clock.tick@1").expect("schema");
        let bindings = ReducerBindings::new("sticky-sum", "/sticky").expect("bindings");
        let output_schema = bindings.output_schema.clone();
        let interpreter =
            Arc::new(ReducerInterpreter::new(SumReducer, bindings).expect("interpreter"));
        harness
            .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        interpreter.wait_ready().await.expect("ready");

        // Register a clock path and emit an LLM-derived + externally-tainted event into the reducer.
        let tick_path = totem_core::Path::new("/adapters/clock/sticky").expect("path");
        let tick_tid = harness
            .register_thing(
                "/adapters/clock/sticky",
                vec![input_schema.clone()],
                Vec::new(),
            )
            .expect("register");
        let mut llm_event = Event::fact(
            tick_tid,
            tick_path,
            input_schema.clone(),
            json!({
                "schedule": "sticky",
                "interval_ms": 1000,
                "sequence": 1,
                "emitted_at": "2026-12-01T00:00:00Z"
            }),
            PrincipalId::root(),
            Origin::LlmDerived,
        );
        llm_event.provenance.tainted_by_external = true;
        harness.bus().emit(llm_event).expect("emit llm event");

        let first = harness
            .next_fact_matching(
                "/sticky/state",
                output_schema.clone(),
                Duration::from_secs(5),
            )
            .await
            .expect("first output");
        assert!(first.provenance.llm_derived);
        assert!(first.provenance.tainted_by_external);

        // Now send a completely clean clock tick: sticky state provenance must NOT be laundered!
        harness
            .emit_clock_tick("/adapters/clock/sticky", "sticky", 2)
            .expect("clean tick");
        let second = harness
            .next_fact_matching("/sticky/state", output_schema, Duration::from_secs(5))
            .await
            .expect("second output");
        assert_eq!(second.payload, json!(3));
        assert!(
            second.provenance.llm_derived,
            "llm_derived folded into reducer state must never be laundered by a clean tick"
        );
        assert!(
            second.provenance.tainted_by_external,
            "tainted_by_external folded into reducer state must never be laundered"
        );
    }

    #[test]
    fn downcast_input_only_matches_an_event_input() {
        let event = Event::fact(
            ThingId::mint(),
            totem_core::Path::new("/x").expect("path"),
            SchemaName::parse("door.state@1").expect("schema"),
            json!({ "open": true }),
            PrincipalId::root(),
            Origin::Human,
        );
        assert!(downcast_input::<Event>(&event).is_some());
        assert!(downcast_input::<i64>(&event).is_none());
    }
}
