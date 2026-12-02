//! [`Adapter`] wrapper so the media proxy composes like any other Totem Adapter.
//!
//! The Adapter registers `media.stream@1`, binds the configured address, serves the router
//! until shutdown, and shuts the listener down cleanly. It is built **strictly** from the
//! public [`AdapterContext`] the `Supervisor` hands it: no bus handle, no private core hook.
//! Every authorization question is answered through `AdapterContext::open_session` and the
//! capability-checked [`PrincipalSession`](totem_core::PrincipalSession) it returns.
//!
//! The manifest is validated before the Adapter will run, and its declared
//! [`SandboxCapability::Egress`] must match the configured
//! [`EgressPolicy`](totem_adapter_sdk::EgressPolicy), so an operator can neither widen nor
//! narrow egress behind the manifest's back.

use std::net::SocketAddr;

use async_trait::async_trait;
use tokio::sync::watch;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, EgressRule, Grant, GrantEffect,
    GrantTarget, Path, PrincipalId, PrincipalKind, SandboxCapability, SchemaPattern,
    SubscriberClass,
};

use crate::error::{MediaProxyError, MediaProxyResult};
use crate::server::{MediaProxyConfig, MediaProxyServer};
use crate::source::{media_stream_schema, media_stream_schema_name, MediaSource};

/// Totem Adapter that serves out-of-band camera and media streams.
///
/// The composition root mounts it on a `Supervisor` with the manifest it declares; the proxy
/// never creates a second bus and never holds one directly. Each stream is verified against
/// the `Supervisor`'s live Grant table through the Adapter's own capability-checked session.
pub struct MediaProxyAdapter {
    manifest: AdapterManifest,
    config: MediaProxyConfig,
    sources: Vec<MediaSource>,
    bound_addr_tx: watch::Sender<Option<SocketAddr>>,
    bound_addr_rx: watch::Receiver<Option<SocketAddr>>,
}

impl MediaProxyAdapter {
    /// Builds the Adapter with a manifest whose egress rule matches `config`.
    pub fn new(config: MediaProxyConfig) -> Self {
        let manifest = Self::default_manifest(config.egress.rule.clone());
        Self::assemble(config, manifest)
    }

    /// Builds the Adapter with an explicit manifest.
    ///
    /// The manifest must validate and must declare the same `EgressRule` as
    /// `config.egress`; anything else is refused before the Adapter can be mounted.
    pub fn with_manifest(
        config: MediaProxyConfig,
        manifest: AdapterManifest,
    ) -> MediaProxyResult<Self> {
        manifest
            .validate()
            .map_err(|_| MediaProxyError::InvalidManifest)?;
        let declared = manifest
            .sandbox
            .iter()
            .find_map(|capability| match capability {
                SandboxCapability::Egress(rule) => Some(rule),
                SandboxCapability::Hardware(_) | SandboxCapability::Secret(_) => None,
            });
        if declared != Some(&config.egress.rule) {
            return Err(MediaProxyError::ManifestEgressMismatch);
        }
        Ok(Self::assemble(config, manifest))
    }

    fn assemble(config: MediaProxyConfig, manifest: AdapterManifest) -> Self {
        let (bound_addr_tx, bound_addr_rx) = watch::channel(None);
        Self {
            manifest,
            config,
            sources: Vec::new(),
            bound_addr_tx,
            bound_addr_rx,
        }
    }

    /// Default manifest: owns `/adapters/media-proxy`, emits `media.stream@1`, and asks only
    /// for the egress rule it was configured with.
    pub fn default_manifest(egress: EgressRule) -> AdapterManifest {
        let principal = PrincipalId::new("/adapters/media-proxy").expect("static principal valid");
        let schema = media_stream_schema_name();
        let system_bus = Path::new("/system/bus").expect("static system path valid");
        AdapterManifest {
            name: "totem-media-proxy".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: Path::new("/adapters/media-proxy").expect("static prefix valid"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema.clone()],
            schemas_accepted: Vec::new(),
            bus_grants: vec![Grant::new(
                principal,
                BusAction::RegisterSchema,
                GrantTarget::ExactPath(system_bus),
                SchemaPattern::Exact(schema),
                GrantEffect::Allow,
                PrincipalId::root(),
            )],
            sandbox: vec![SandboxCapability::Egress(egress)],
        }
    }

    /// Returns a `watch::Receiver` yielding the actual bound `SocketAddr` once listening.
    ///
    /// Mounting with `bind_addr` port `0` therefore lets a test discover the real port, just
    /// like `totem-server`'s `ServerAdapter`.
    pub fn bound_addr_watcher(&self) -> watch::Receiver<Option<SocketAddr>> {
        self.bound_addr_rx.clone()
    }

    /// Adds sources that are registered when the Adapter starts.
    pub fn with_sources(mut self, sources: Vec<MediaSource>) -> Self {
        self.sources = sources;
        self
    }

    /// Adds one source that is registered when the Adapter starts.
    pub fn with_source(mut self, source: MediaSource) -> Self {
        self.sources.push(source);
        self
    }

    /// Returns the configured listen address.
    pub fn bind_addr(&self) -> SocketAddr {
        self.config.bind_addr
    }

    /// Returns the effective configuration.
    pub fn config(&self) -> &MediaProxyConfig {
        &self.config
    }
}

#[async_trait]
impl Adapter for MediaProxyAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        ctx.register_schema(media_stream_schema())
            .map_err(|err| CoreError::Adapter(format!("media stream schema rejected: {err}")))?;

        // The server is built from the Adapter's own context and nothing else.
        let server = MediaProxyServer::from_context(ctx, self.config.clone())
            .map_err(|err| CoreError::Adapter(format!("media proxy refused to start: {err}")))?;

        for source in &self.sources {
            server
                .registry()
                .register_source(source.clone())
                .await
                .map_err(|err| CoreError::Adapter(format!("media source rejected: {err}")))?;
        }

        let bound = server
            .bind_configured()
            .await
            .map_err(|err| CoreError::Adapter(format!("media proxy failed to bind: {err}")))?;
        let _ = self.bound_addr_tx.send(Some(bound.local_addr()));
        tracing::info!(address = %bound.local_addr(), "media proxy listening");

        while !*shutdown.borrow() {
            if shutdown.changed().await.is_err() {
                break;
            }
        }

        // Signalling the shared flag first terminates every in-flight stream mid-chunk.
        bound.shutdown().await;
        let _ = self.bound_addr_tx.send(None);
        Ok(())
    }
}

impl std::fmt::Debug for MediaProxyAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaProxyAdapter")
            .field("principal", &self.manifest.principal)
            .field("bind_addr", &self.config.bind_addr)
            .field("sources", &self.sources.len())
            .finish()
    }
}
