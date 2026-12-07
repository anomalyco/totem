//! Wiring that turns a validated [`HelpersConfig`] into a runnable Totem [`Adapter`].
//!
//! Everything here goes strictly through `totem-adapter-sdk`'s public [`AdapterApp`] builder,
//! which in turn uses only `totem-core`'s public `Adapter` / `AdapterContext` API. There is no
//! private hook, no direct state write into another adapter, and no egress: helpers hold
//! state, aggregate observations and forward Requests, they never talk to the network.

use std::collections::BTreeSet;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::Semaphore;
use totem_adapter_sdk::schemas as sdk_schemas;
use totem_adapter_sdk::{AdapterApp, AdapterRuntime, HealthReport, SdkError, SdkResult};

use crate::config::{HelpersConfig, MAX_FANOUT_CONCURRENCY};
use crate::store::{HelperStore, SAVE_RETRY_EVERY};
use crate::{
    aggregate_sensor, counter, groups, input_boolean, input_number, input_select, names, proxy,
    schemas, timer, utility_meter,
};

/// Builds the Helpers adapter for `config`.
///
/// A group that cannot work (one that contains itself, or a member it cannot read) is left out
/// and logged by name, so one bad group never stops every other helper. The rest of the
/// configuration is then validated, so an invalid helper, a path outside `owned_prefix`, a
/// duplicate path or a dependency cycle fails here rather than half-way through startup.
///
/// Three cross-cutting steps happen before anything is installed:
///
/// 1. **Every schema this adapter emits or requests is registered.** That includes the SDK's
///    `switch@1`, `brightness@1` and `occupancy@1`, so the adapter still starts on a bus where
///    no other adapter has registered them yet (any adapter is removable without breaking
///    unrelated ones). Registration is idempotent for identical descriptors. `clock.tick@1`
///    is deliberately NOT registered: this adapter only observes ticks, and another adapter in
///    this workspace owns a different descriptor for it.
/// 2. **Nested groups are flattened to their leaf members.** A group whose member is another
///    configured group observes and commands that group's leaves directly, so a fan-out never
///    targets another group of this adapter and can never multiply in-flight member Requests.
/// 3. **One fan-out limiter is shared by every group.** `totem-core` caps pending Requests per
///    principal, so the bound has to be adapter-wide rather than per Request.
///
/// A group member may still be another helper of this adapter (an input boolean accepts
/// `switch@1`), so a fan-out can hand a Request back to this adapter's own handler pool. That
/// is a bounded stall — the fan-out budget and the caller's deadline both cap it — not a
/// deadlock, and it is why the limiter is shared.
///
/// # Errors
///
/// Returns [`SdkError`] when the configuration is invalid or the adapter cannot be built.
pub fn build_adapter(config: HelpersConfig) -> SdkResult<Arc<AdapterApp>> {
    // One bad group never stops every other helper: it is left out and named, and the rest
    // run. `totemd check` refuses such a group before the hub starts.
    let (config, left_out) = config.without_broken_groups();
    for (group, why) in &left_out {
        tracing::warn!(
            group = %group,
            reason = %why,
            "A group in the hub was left out because it cannot work; every other helper still runs"
        );
    }
    config.validate().map_err(SdkError::from)?;

    let expanded_groups = groups::expand_nested_groups(&config.groups).map_err(SdkError::from)?;
    for group in &expanded_groups {
        // Flattening can merge members; re-check every expanded group before it is installed.
        group.validate().map_err(SdkError::from)?;
    }
    let fanout = Arc::new(Semaphore::new(MAX_FANOUT_CONCURRENCY.max(1)));
    let max_clock_skew_secs = config.max_clock_skew_secs;

    let mut builder = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .egress_none()
        .allow_clock_ticks()
        .register_schemas(schemas::all_schemas())
        .register_schemas([names::name_schema()])
        .register_schemas([
            sdk_schemas::switch_schema(),
            sdk_schemas::brightness_schema(),
            sdk_schemas::occupancy_schema(),
            sdk_schemas::availability_schema(),
        ]);

    // What the helpers held before a restart; values of helpers no longer configured are
    // forgotten, so a helper added again later starts from its settings.
    let store = Arc::new(match &config.state_file {
        Some(file) => HelperStore::open_retrying(file, config.save_retry_every.unwrap_or(SAVE_RETRY_EVERY)),
        None => HelperStore::in_memory(),
    });
    // The integration's status says when saving fails, and when it works again.
    let saving_store = Arc::clone(&store);
    builder = builder.on_init(move |rt: AdapterRuntime<()>| {
        let store = Arc::clone(&saving_store);
        async move {
            let name = rt.ctx().manifest().name.clone();
            store.on_saving(Arc::new(move |failing: Option<&crate::store::NotKept>| {
                let report = match failing {
                    Some(err) => HealthReport::degraded(name.clone(), err.status()),
                    None => HealthReport::running(name.clone()),
                };
                if let Err(err) = rt.report_health(&report) {
                    tracing::debug!(error = %err, "could not say whether the helpers' values are kept");
                }
            }));
            Ok(())
        }
    });
    let held: BTreeSet<String> = config
        .input_booleans
        .iter()
        .map(|cfg| cfg.path.clone())
        .chain(config.input_numbers.iter().map(|cfg| cfg.path.clone()))
        .chain(config.input_selects.iter().map(|cfg| cfg.path.clone()))
        .chain(config.counters.iter().map(|cfg| cfg.path.clone()))
        .chain(config.timers.iter().map(|cfg| cfg.path.clone()))
        .collect();
    store.keep_only(&held);

    for cfg in &config.input_booleans {
        builder = input_boolean::install_with_store(builder, cfg, Arc::clone(&store))?;
    }
    for cfg in &config.input_numbers {
        builder = input_number::install_with_store(builder, cfg, Arc::clone(&store))?;
    }
    for cfg in &config.input_selects {
        builder = input_select::install_with_store(builder, cfg, Arc::clone(&store))?;
    }
    for cfg in &config.counters {
        builder = counter::install_with_store(builder, cfg, Arc::clone(&store))?;
    }
    for cfg in &config.timers {
        builder = timer::install_with_store(builder, cfg, max_clock_skew_secs, Arc::clone(&store))?;
    }
    for cfg in &expanded_groups {
        builder = groups::install_with_limiter(builder, cfg, Arc::clone(&fanout))?;
    }
    for cfg in &config.utility_meters {
        builder = utility_meter::install(builder, cfg, max_clock_skew_secs)?;
    }
    for cfg in &config.aggregate_sensors {
        builder = aggregate_sensor::install(builder, cfg)?;
    }

    let dep_graph = Arc::new(Mutex::new(proxy::DependencyGraph::from_config(&config)));
    for cfg in &config.proxies {
        let parsed = cfg.parse().map_err(SdkError::from)?;
        for trait_spec in &parsed.traits {
            builder = builder.register_schema(trait_spec.schema_descriptor());
        }
        builder = proxy::install_with_graph(builder, &parsed, Arc::clone(&dep_graph))?;
    }

    Ok(Arc::new(builder.build()?))
}
