//! Clock-driven HTTP Poller adapter (`clock.tick@1` -> SSRF-checked `reqwest` JSON fetch
//! -> normalized `ExternalUntrusted` Event).

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind,
    RouteFilter, SandboxCapability, Schema, SchemaName, SchemaPattern, SecretMode, SubscriberClass,
    Subscription, ThingId,
};
use tracing::warn;

use crate::egress::validate_outbound_url;
use crate::extract::PayloadMapping;
use crate::schemas;
use crate::webhook::register_schema_idempotent;

/// Default maximum HTTP response body size read by the poller (2 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Configuration for one HTTP JSON endpoint polled on `clock.tick@1`.
#[derive(Debug, Clone)]
pub struct PollTargetConfig {
    pub name: String,
    pub url: String,
    pub thing_path: Path,
    pub headers: BTreeMap<String, String>,
    /// Optional opaque secret handle declared in the adapter manifest (e.g. `secret://weather_api`).
    pub secret_handle: Option<String>,
    /// Poll once every N `clock.tick@1` events (defaults to 1).
    pub every_n_ticks: u64,
    pub timeout_ms: u64,
    /// Maximum response body size in bytes (defaults to 2 MiB).
    pub max_response_bytes: usize,
    /// When `true`, suppresses emitting identical consecutive normalized payloads.
    pub change_only: bool,
    pub mapping: PayloadMapping,
}

impl PollTargetConfig {
    pub fn new(
        name: impl Into<String>,
        url: impl Into<String>,
        thing_path: Path,
        mapping: PayloadMapping,
    ) -> Self {
        Self {
            name: name.into(),
            url: url.into(),
            thing_path,
            headers: BTreeMap::new(),
            secret_handle: None,
            every_n_ticks: 1,
            timeout_ms: 5_000,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            change_only: false,
            mapping,
        }
    }

    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }

    /// Declares an opaque secret handle in the adapter manifest for credentialed endpoints.
    pub fn with_secret_handle(mut self, handle: impl Into<String>) -> Self {
        self.secret_handle = Some(handle.into());
        self
    }

    pub fn with_every_n_ticks(mut self, n: u64) -> Self {
        self.every_n_ticks = n.max(1);
        self
    }

    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes.max(1);
        self
    }

    pub fn with_change_only(mut self, change_only: bool) -> Self {
        self.change_only = change_only;
        self
    }
}

/// Configuration for [`HttpPollerAdapter`].
#[derive(Debug, Clone)]
pub struct HttpPollerConfig {
    pub name: String,
    pub principal: PrincipalId,
    pub owned_prefix: Path,
    pub clock_path_glob: PathGlob,
    pub targets: Vec<PollTargetConfig>,
    pub egress: EgressRule,
}

impl HttpPollerConfig {
    pub fn new(targets: Vec<PollTargetConfig>) -> Self {
        Self {
            name: "wrath-adapter-http-poller".to_string(),
            principal: PrincipalId::new("/adapters/http-poller").expect("static principal valid"),
            owned_prefix: Path::new("/adapters/http-poller").expect("static prefix valid"),
            clock_path_glob: PathGlob::new("/adapters/clock/**").expect("static glob valid"),
            targets,
            egress: EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            },
        }
    }
}

pub(crate) struct RegisteredPollTarget {
    pub thing_id: ThingId,
    pub config: PollTargetConfig,
    pub last_payload: Option<Value>,
    pub was_down: bool,
}

pub(crate) fn collect_poller_secret_capabilities(
    targets: &[PollTargetConfig],
) -> Vec<SandboxCapability> {
    let mut caps = Vec::new();
    for target in targets {
        let explicit = target.secret_handle.clone();
        let implicit_auth = target.headers.keys().any(|k| {
            let lower = k.to_ascii_lowercase();
            lower == "authorization" || lower == "x-api-key" || lower == "api-key"
        });
        let handle = explicit.or_else(|| {
            if implicit_auth {
                Some(format!("secret://http-poller/{}", target.name))
            } else {
                None
            }
        });
        if let Some(handle) = handle {
            let cap = SandboxCapability::Secret(SecretMode::OpaqueHandle { handle });
            if !caps.contains(&cap) {
                caps.push(cap);
            }
        }
    }
    caps
}

pub(crate) fn register_poll_targets(
    ctx: &AdapterContext,
    targets: &[PollTargetConfig],
) -> Result<Vec<RegisteredPollTarget>, CoreError> {
    let mut out = Vec::with_capacity(targets.len());
    for target in targets {
        register_schema_idempotent(
            ctx,
            Schema::new(target.mapping.schema.clone(), json!({ "type": "object" })),
        )?;
        let thing_id = ctx.register_thing(
            target.thing_path.clone(),
            vec![target.mapping.schema.clone(), schemas::availability()],
            Vec::new(),
        )?;
        out.push(RegisteredPollTarget {
            thing_id,
            config: target.clone(),
            last_payload: None,
            was_down: false,
        });
    }
    Ok(out)
}

/// Subscribes to the clock ticks that drive polling.
///
/// Subscribe before announcing readiness so a tick sent as soon as the adapter
/// is listening reaches the poller.
pub(crate) fn subscribe_clock(ctx: &AdapterContext, clock_path_glob: PathGlob) -> Subscription {
    ctx.subscribe_observer(
        RouteFilter::new(
            GrantTarget::PathGlob(clock_path_glob),
            SchemaPattern::Exact(schemas::clock_tick()),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 32 },
    )
}

pub(crate) async fn run_poller_loop(
    ctx: AdapterContext,
    clock_sub: Subscription,
    egress_rule: EgressRule,
    mut targets: Vec<RegisteredPollTarget>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), CoreError> {

    let mut tick_count: u64 = 0;

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            maybe_delivery = clock_sub.recv() => {
                let Some(_delivery) = maybe_delivery else {
                    break;
                };
                tick_count = tick_count.saturating_add(1);
                for target in &mut targets {
                    let stride = target.config.every_n_ticks.max(1);
                    if !tick_count.is_multiple_of(stride) {
                        continue;
                    }
                    poll_single_target(&ctx, &egress_rule, target).await;
                }
            }
        }
    }

    Ok(())
}

async fn poll_single_target(
    ctx: &AdapterContext,
    egress_rule: &EgressRule,
    target: &mut RegisteredPollTarget,
) {
    // 1. Validate URL scheme, host, and ALL resolved IPs against manifest egress policy (SSRF defense).
    let validated = match validate_outbound_url(&target.config.url, egress_rule).await {
        Ok(v) => v,
        Err(err) => {
            mark_target_down(ctx, target, format!("egress blocked: {err}"));
            return;
        }
    };

    // 2. Build a redirect-disabled reqwest client pinned to the validated resolved socket addresses
    //    (prevents both 30x redirect SSRF and DNS rebinding TOCTOU).
    let client = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(&validated.host, &validated.addrs)
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            mark_target_down(
                ctx,
                target,
                format!("http client build failed: {}", err.without_url()),
            );
            return;
        }
    };

    let mut req = client
        .get(validated.url)
        .timeout(Duration::from_millis(target.config.timeout_ms.max(50)));
    for (k, v) in &target.config.headers {
        req = req.header(k.as_str(), v.as_str());
    }

    let mut response = match req.send().await {
        Ok(resp) => resp,
        Err(err) => {
            let safe_err = err.without_url();
            warn!(target = %target.config.name, error = %safe_err, "HTTP poll request failed");
            mark_target_down(ctx, target, format!("http request failed: {safe_err}"));
            return;
        }
    };

    let status = response.status();
    if status.is_redirection() {
        mark_target_down(
            ctx,
            target,
            format!("redirect blocked ({status}): redirects are disabled"),
        );
        return;
    }

    if !status.is_success() {
        mark_target_down(ctx, target, format!("upstream returned HTTP {status}"));
        return;
    }

    // 3. Enforce strict response body size cap (prevents memory exhaustion DoS).
    let max_bytes = target.config.max_response_bytes.max(1);
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            mark_target_down(
                ctx,
                target,
                format!("response Content-Length {len} exceeds max {max_bytes} bytes"),
            );
            return;
        }
    }

    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len().saturating_add(chunk.len()) > max_bytes {
                    mark_target_down(
                        ctx,
                        target,
                        format!("response body exceeded max {max_bytes} bytes"),
                    );
                    return;
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(err) => {
                let safe_err = err.without_url();
                warn!(target = %target.config.name, error = %safe_err, "HTTP poll body read failed");
                mark_target_down(ctx, target, format!("response read failed: {safe_err}"));
                return;
            }
        }
    }

    let raw_json: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            mark_target_down(ctx, target, format!("invalid JSON body: {err}"));
            return;
        }
    };

    let obs = match target.config.mapping.normalize(&raw_json) {
        Ok(o) => o,
        Err(err) => {
            mark_target_down(ctx, target, format!("field extraction failed: {err}"));
            return;
        }
    };

    if target.was_down {
        target.was_down = false;
        let up_event = Event::fact(
            target.thing_id,
            target.config.thing_path.clone(),
            schemas::availability(),
            json!({
                "status": "up",
                "target": target.config.name,
            }),
            ctx.principal().clone(),
            Origin::ExternalUntrusted,
        );
        let _ = ctx.emit(up_event);
    }

    if target.config.change_only && target.last_payload.as_ref() == Some(&obs.payload) {
        return;
    }
    target.last_payload = Some(obs.payload.clone());

    let event = obs.into_event(
        target.thing_id,
        target.config.thing_path.clone(),
        ctx.principal().clone(),
    );
    if let Err(err) = ctx.emit(event) {
        warn!(target = %target.config.name, error = %err, "Could not publish a reading from a web address");
    }
}

fn mark_target_down(ctx: &AdapterContext, target: &mut RegisteredPollTarget, reason: String) {
    target.was_down = true;
    let down_event = Event::fact(
        target.thing_id,
        target.config.thing_path.clone(),
        schemas::availability(),
        json!({
            "status": "down",
            "target": target.config.name,
            "reason": reason,
        }),
        ctx.principal().clone(),
        Origin::ExternalUntrusted,
    );
    let _ = ctx.emit(down_event);
}

/// Clock-driven HTTP Poller Adapter implementing [`wrath_adapter_sdk::wrath_core::Adapter`].
pub struct HttpPollerAdapter {
    config: HttpPollerConfig,
    manifest: AdapterManifest,
}

impl HttpPollerAdapter {
    pub fn new(config: HttpPollerConfig) -> Self {
        let prefix_glob = PathGlob::new(format!("{}/**", config.owned_prefix.as_str()))
            .expect("valid owned_prefix yields valid glob");

        let mut schemas_emitted: Vec<SchemaName> =
            vec![SchemaName::adapter_health(), schemas::availability()];
        for t in &config.targets {
            if !schemas_emitted.contains(&t.mapping.schema) {
                schemas_emitted.push(t.mapping.schema.clone());
            }
        }

        let bus_grants = vec![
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
                BusAction::Receive,
                GrantTarget::PathGlob(config.clock_path_glob.clone()),
                SchemaPattern::Exact(schemas::clock_tick()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::RegisterSchema,
                GrantTarget::ExactPath(Path::new("/system/bus").expect("static bus path valid")),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
        ];

        let mut sandbox = vec![SandboxCapability::Egress(config.egress.clone())];
        sandbox.extend(collect_poller_secret_capabilities(&config.targets));

        let manifest = AdapterManifest {
            name: config.name.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: config.principal.clone(),
            principal_kind: PrincipalKind::ExternalUntrusted,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: config.owned_prefix.clone(),
            is_policy_adapter: false,
            schemas_emitted,
            schemas_accepted: vec![schemas::clock_tick()],
            bus_grants,
            sandbox,
        };

        Self { config, manifest }
    }
}

#[async_trait]
impl Adapter for HttpPollerAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // Its own definitions must be the ones in place: one refused or defined differently
        // stops it with a reason naming it.
        wrath_adapter_sdk::register_definitions(&ctx, schemas::builtin_http_schemas())?;
        let targets = register_poll_targets(&ctx, &self.config.targets)?;
        let clock_sub = subscribe_clock(&ctx, self.config.clock_path_glob.clone());
        run_poller_loop(
            ctx,
            clock_sub,
            self.config.egress.clone(),
            targets,
            shutdown,
        )
        .await
    }
}
