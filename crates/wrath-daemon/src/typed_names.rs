//! A listed device publishes the name it was given, exactly as typed.
//!
//! An integration that takes a list of devices keeps each device by an id made from its name
//! (`Café Strip` is `cafe-strip`) and its paths are made from that id, while the name as typed
//! is kept beside the settings. A name made back up from a path can only guess (`Cafe Strip`,
//! `Device 49f66fce`), so each of the integration's Adapters is started wrapped: every Thing it
//! mounts for a named device publishes that device's name as a retained `name@1` Fact, the one
//! definition the in-hub helpers publish theirs with ([`wrath_adapter_sdk::names`]). The
//! integration's own code does not change, so no integration can forget it.

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::watch;
use wrath_adapter_sdk::names::{self, TypedNames};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, Event, Grant, GrantEffect,
    GrantTarget, MountHook, Origin, PathGlob, PrincipalId, SchemaPattern,
};

/// `adapter`, publishing the name each of its Things' device was given in `names`.
pub(crate) fn publishing(
    adapter: Arc<dyn Adapter>,
    names: Option<Arc<TypedNames>>,
    pins: MountHook,
) -> Arc<dyn Adapter> {
    let mut manifest = adapter.manifest().clone();
    if names.is_none() {
        return Arc::new(Publishing {
            inner: adapter,
            manifest,
            names,
            pins,
        });
    }
    let schema = names::name();
    if !manifest.schemas_emitted.contains(&schema) {
        manifest.schemas_emitted.push(schema.clone());
    }
    let principal = manifest.principal.clone();
    let own = PathGlob::new(format!(
        "{}/**",
        manifest.owned_prefix.as_str().trim_end_matches('/')
    ))
    .map(GrantTarget::PathGlob)
    .unwrap_or_else(|_| GrantTarget::ExactPath(manifest.owned_prefix.clone()));
    manifest.bus_grants.push(Grant::new(
        principal.clone(),
        BusAction::Emit,
        own,
        SchemaPattern::Exact(schema.clone()),
        GrantEffect::Allow,
        PrincipalId::root(),
    ));
    manifest.bus_grants.push(
        Grant::new(
            principal,
            BusAction::RegisterSchema,
            GrantTarget::ExactPath(wrath_core::kernel::system_bus_path()),
            SchemaPattern::Exact(schema),
            GrantEffect::Allow,
            PrincipalId::root(),
        )
        .with_follow_new(true),
    );
    Arc::new(Publishing {
        inner: adapter,
        manifest,
        names,
        pins,
    })
}

struct Publishing {
    inner: Arc<dyn Adapter>,
    manifest: AdapterManifest,
    names: Option<Arc<TypedNames>>,
    pins: MountHook,
}

#[async_trait]
impl Adapter for Publishing {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let pins = self.pins.clone();
        let Some(names) = self.names.clone() else {
            return self.inner.run(ctx.with_mount_hook(pins), shutdown).await;
        };
        if let Err(err) = ctx.register_schema(names::name_schema()) {
            tracing::warn!(error = %err, "the names of an integration's devices could not be published");
            return self.inner.run(ctx.with_mount_hook(pins), shutdown).await;
        }
        let hook: MountHook = Arc::new(move |ctx, thing, path| {
            pins(ctx, thing, path);
            let Some(name) = names.name_for(path) else {
                return;
            };
            let fact = Event::fact(
                thing,
                path.clone(),
                names::name(),
                names::name_payload(&name),
                ctx.principal().clone(),
                Origin::Adapter,
            );
            if let Err(err) = ctx.emit(fact) {
                tracing::warn!(path = %path, error = %err, "a device's name could not be published");
            }
        });
        self.inner.run(ctx.with_mount_hook(hook), shutdown).await
    }
}
