//! Unified HTTP Adapter combining inbound HMAC Webhooks and clock-driven HTTP Polling
//! in a single `totem_adapter_sdk::totem_core::Adapter`.

use std::net::SocketAddr;

use async_trait::async_trait;
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex};
use totem_adapter_sdk::totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, EgressRule, Grant, GrantEffect,
    GrantTarget, Path, PathGlob, PrincipalId, PrincipalKind, SandboxCapability, SchemaName,
    SchemaPattern, SubscriberClass,
};

use crate::poller::{
    collect_poller_secret_capabilities, register_poll_targets, run_poller_loop, subscribe_clock, PollTargetConfig,
};
use crate::schemas;
use crate::webhook::{
    build_webhook_router, collect_webhook_secret_capabilities,
    register_webhook_endpoints, WebhookEndpointConfig, DEFAULT_MAX_WEBHOOK_BODY_BYTES,
};

/// Configuration for the unified [`HttpAdapter`].
#[derive(Debug, Clone)]
pub struct UnifiedHttpConfig {
    pub name: String,
    pub principal: PrincipalId,
    pub owned_prefix: Path,
    pub bind_addr: Option<SocketAddr>,
    pub clock_path_glob: PathGlob,
    pub webhooks: Vec<WebhookEndpointConfig>,
    pub poll_targets: Vec<PollTargetConfig>,
    pub egress: EgressRule,
    pub max_webhook_body_bytes: usize,
}

impl UnifiedHttpConfig {
    pub fn new(
        bind_addr: Option<SocketAddr>,
        webhooks: Vec<WebhookEndpointConfig>,
        poll_targets: Vec<PollTargetConfig>,
    ) -> Self {
        Self {
            name: "totem-adapter-http".to_string(),
            principal: PrincipalId::new("/adapters/http").expect("static principal valid"),
            owned_prefix: Path::new("/adapters/http").expect("static prefix valid"),
            bind_addr,
            clock_path_glob: PathGlob::new("/adapters/clock/**").expect("static glob valid"),
            webhooks,
            poll_targets,
            egress: EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            },
            max_webhook_body_bytes: DEFAULT_MAX_WEBHOOK_BODY_BYTES,
        }
    }
}

/// Unified HTTP Adapter serving both Push Webhooks and Clock-Driven Pull Polling.
pub struct HttpAdapter {
    config: UnifiedHttpConfig,
    manifest: AdapterManifest,
    prebound_listener: Mutex<Option<TcpListener>>,
    bound_addr_tx: watch::Sender<Option<SocketAddr>>,
    bound_addr_rx: watch::Receiver<Option<SocketAddr>>,
}

impl HttpAdapter {
    pub fn new(config: UnifiedHttpConfig) -> Self {
        let (bound_addr_tx, bound_addr_rx) = watch::channel(None);
        let manifest = build_unified_manifest(&config);
        Self {
            config,
            manifest,
            prebound_listener: Mutex::new(None),
            bound_addr_tx,
            bound_addr_rx,
        }
    }

    pub fn with_listener(
        mut config: UnifiedHttpConfig,
        listener: TcpListener,
    ) -> std::io::Result<Self> {
        let local_addr = listener.local_addr()?;
        config.bind_addr = Some(local_addr);
        let (bound_addr_tx, bound_addr_rx) = watch::channel(Some(local_addr));
        let manifest = build_unified_manifest(&config);
        Ok(Self {
            config,
            manifest,
            prebound_listener: Mutex::new(Some(listener)),
            bound_addr_tx,
            bound_addr_rx,
        })
    }

    pub fn bound_addr_watcher(&self) -> watch::Receiver<Option<SocketAddr>> {
        self.bound_addr_rx.clone()
    }
}

fn build_unified_manifest(config: &UnifiedHttpConfig) -> AdapterManifest {
    let prefix_glob = PathGlob::new(format!("{}/**", config.owned_prefix.as_str()))
        .expect("valid owned_prefix yields valid glob");

    let mut schemas_emitted: Vec<SchemaName> =
        vec![SchemaName::adapter_health(), schemas::availability()];
    for ep in &config.webhooks {
        if !schemas_emitted.contains(&ep.mapping.schema) {
            schemas_emitted.push(ep.mapping.schema.clone());
        }
    }
    for pt in &config.poll_targets {
        if !schemas_emitted.contains(&pt.mapping.schema) {
            schemas_emitted.push(pt.mapping.schema.clone());
        }
    }

    let mut bus_grants = vec![
        Grant::new(
            config.principal.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(prefix_glob),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ),
        Grant::new(
            config.principal.clone(),
            BusAction::Emit,
            GrantTarget::ExactPath(config.owned_prefix.clone()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        )
        .with_follow_new(true),
        Grant::new(
            config.principal.clone(),
            BusAction::RegisterSchema,
            GrantTarget::ExactPath(Path::new("/system/bus").expect("static bus path valid")),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ),
    ];

    let mut schemas_accepted = Vec::new();
    if !config.poll_targets.is_empty() {
        schemas_accepted.push(schemas::clock_tick());
        bus_grants.push(Grant::new(
            config.principal.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(config.clock_path_glob.clone()),
            SchemaPattern::Exact(schemas::clock_tick()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ));
    }

    let mut sandbox = vec![SandboxCapability::Egress(config.egress.clone())];
    for cap in collect_webhook_secret_capabilities(&config.webhooks, &config.egress) {
        if !sandbox.contains(&cap) {
            sandbox.push(cap);
        }
    }
    for cap in collect_poller_secret_capabilities(&config.poll_targets) {
        if !sandbox.contains(&cap) {
            sandbox.push(cap);
        }
    }

    AdapterManifest {
        name: config.name.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        principal: config.principal.clone(),
        principal_kind: PrincipalKind::ExternalUntrusted,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: config.owned_prefix.clone(),
        is_policy_adapter: false,
        schemas_emitted,
        schemas_accepted,
        bus_grants,
        sandbox,
    }
}

#[async_trait]
impl Adapter for HttpAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // Its own definitions must be the ones in place: one refused or defined differently
        // stops it with a reason naming it.
        totem_adapter_sdk::register_definitions(&ctx, schemas::builtin_http_schemas())?;

        let webhook_endpoints = register_webhook_endpoints(&ctx, &self.config.webhooks)?;
        let poll_targets = register_poll_targets(&ctx, &self.config.poll_targets)?;

        let poller_handle = if !poll_targets.is_empty() {
            let poller_ctx = ctx.clone();
            // Subscribed here, before the poller's task is spawned and before the listener is
            // bound: once the adapter says it is listening, a clock tick reaches the poller.
            let clock_sub = subscribe_clock(&ctx, self.config.clock_path_glob.clone());
            let egress = self.config.egress.clone();
            let poller_shutdown = shutdown.clone();
            Some(tokio::spawn(async move {
                run_poller_loop(poller_ctx, clock_sub, egress, poll_targets, poller_shutdown).await
            }))
        } else {
            None
        };

        let server_result = if !webhook_endpoints.is_empty() {
            let listener = match self.prebound_listener.lock().await.take() {
                Some(l) => l,
                None => {
                    let addr = self
                        .config
                        .bind_addr
                        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
                    TcpListener::bind(addr)
                        .await
                        .map_err(|e| CoreError::Adapter(format!("failed to bind {addr}: {e}")))?
                }
            };
            if let Ok(addr) = listener.local_addr() {
                let _ = self.bound_addr_tx.send(Some(addr));
            }
            let app = build_webhook_router(ctx, webhook_endpoints, self.config.max_webhook_body_bytes);
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    loop {
                        if *shutdown.borrow() {
                            break;
                        }
                        if shutdown.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await
                .map_err(|e| CoreError::Adapter(format!("webhook server terminated: {e}")))
        } else {
            loop {
                if *shutdown.borrow() {
                    break;
                }
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
            Ok(())
        };

        if let Some(handle) = poller_handle {
            let _ = handle.await;
        }
        server_result
    }
}
