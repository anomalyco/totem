//! `totem-adapter-notify`: clean-room Notification Adapter built on `totem-adapter-sdk`.
//!
//! Converts `notify.send.request@1` Requests into deliveries through ntfy, Pushover,
//! an HMAC-SHA256 signed Webhook, or an in-memory mock sink.
//!
//! # Routing
//! - `{owned_prefix}/send` — root dispatch Thing accepting `notify.send.request@1`; it can only
//!   deliver on the adapter's `default_channel`.
//! - `{owned_prefix}/channels/{name}` — one Thing per configured channel; it can only deliver
//!   on `{name}`.
//!
//! A payload `channel` field never overrides the addressed Thing (H7): a Request that names a
//! different channel than the Thing it targets is rejected, so a principal granted on
//! `/notify/send` cannot reach `/notify/channels/pager` by stuffing `"channel": "pager"` into
//! its payload.
//!
//! # Safety
//! - Payloads are strictly validated (bounded body/title/tags/URLs, no control characters in
//!   anything that becomes an HTTP header).
//! - Every channel is rate limited by a bounded token bucket keyed by `(principal, channel)`;
//!   `Urgent` notifications may use a separate bounded emergency reserve, and duplicate
//!   `dedup_key`s within the TTL are suppressed instead of re-sent — but only **after** a
//!   delivery actually succeeded (H6).
//! - Sink credentials are never logged or emitted: `Debug` redacts them and every failure path
//!   passes through [`sinks::redact_secrets`] and [`sinks::strip_control_chars`] before a
//!   `notify.delivery@1` Fact, a response, or a log line is produced. Upstream response bodies
//!   are never echoed: only `upstream returned HTTP <status>` survives (M13).
//! - Sink credentials are declared honestly on the manifest: a sink holding a raw in-process
//!   secret declares `SecretMode::DirectLocalOnly`, which `totem-core`'s Exfiltration Triangle
//!   rejects when combined with internet egress. Every network sink's own egress policy must be
//!   within — never wider than — the Adapter's declared [`EgressRule`].
//! - HTTP egress goes through [`totem_adapter_sdk::HttpClient`] (no redirects, DNS-rebinding-safe
//!   SSRF policy, cloud-metadata blocking, capped bodies).

pub mod ratelimit;
pub mod schemas;
pub mod sinks;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use totem_adapter_sdk::totem_core::{EgressRule, Path, PrincipalKind, SecretMode};
use totem_adapter_sdk::{AdapterApp, HandlerResponse, RequestContext, SdkError, SdkResult};

pub use ratelimit::{
    RateClock, RateLimitConfig, RateLimitDecision, RateLimiter, RatePool, RateReservation,
};
pub use schemas::{
    notify_delivery, notify_delivery_schema, notify_send_request, notify_send_request_schema,
    validate_channel_name, NotifyDelivery, NotifyPriority, NotifySendRequest, MAX_BODY_BYTES,
    MAX_CHANNEL_BYTES, MAX_CLICK_URL_BYTES, MAX_DEDUP_KEY_BYTES, MAX_TAGS, MAX_TAG_BYTES,
    MAX_TITLE_BYTES,
};
pub use sinks::{
    redact_secrets, strip_control_chars, verify_webhook_signature, MockSink, NotifySink, NtfySink,
    PushoverSink, RecordedNotification, SignedWebhookSink, SinkAuth, SinkReceipt,
    DEFAULT_PUSHOVER_API_URL, DIRECT_LOCAL_HANDLE, NTFY_MAX_MESSAGE_BYTES, PUSHOVER_EXPIRE_SECS,
    PUSHOVER_MAX_MESSAGE_BYTES, PUSHOVER_RETRY_SECS, REDACTED, SECRET_HANDLE_HEADER,
    USER_HANDLE_HEADER,
};

/// Default adapter name.
pub const DEFAULT_ADAPTER_NAME: &str = "notify";
/// Default owned prefix.
pub const DEFAULT_OWNED_PREFIX: &str = "/notify";
/// Default channel used when neither the Thing path nor the payload names one.
pub const DEFAULT_CHANNEL: &str = "default";
/// Conventional opaque handle name for a single internet-facing notification credential.
pub const DEFAULT_SECRET_HANDLE: &str = "secret://notify_egress";

/// Configuration for the Notification Adapter.
#[derive(Clone)]
pub struct NotifyAdapterConfig {
    /// Adapter name (also used for the default principal `/adapters/{name}`).
    pub adapter_name: String,
    /// Owned Path prefix; all Things mount beneath it.
    pub owned_prefix: String,
    /// Channel used by `{prefix}/send` and by Requests that name no channel at all.
    pub default_channel: String,
    /// Configured channels, each backed by a [`NotifySink`].
    pub channels: BTreeMap<String, Arc<dyn NotifySink>>,
    /// Declared network egress rule.
    pub egress_rule: EgressRule,
    /// Extra declared secret access modes, on top of what the configured sinks require.
    pub secret_handles: Vec<SecretMode>,
    /// Per-channel rate limit, dedup, and bounded-memory configuration.
    pub rate_limit: RateLimitConfig,
}

impl NotifyAdapterConfig {
    /// Creates a configuration with sensible defaults for `egress_rule`.
    pub fn new(egress_rule: EgressRule) -> Self {
        Self {
            adapter_name: DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            default_channel: DEFAULT_CHANNEL.to_string(),
            channels: BTreeMap::new(),
            egress_rule,
            secret_handles: Vec::new(),
            rate_limit: RateLimitConfig::default(),
        }
    }

    /// Adds (or replaces) a channel backed by `sink`.
    pub fn with_channel(
        mut self,
        name: impl Into<String>,
        sink: Arc<dyn NotifySink>,
    ) -> SdkResult<Self> {
        let name = name.into();
        validate_channel_name(&name)?;
        self.channels.insert(name, sink);
        Ok(self)
    }

    /// Sets the default channel name.
    pub fn with_default_channel(mut self, name: impl Into<String>) -> Self {
        self.default_channel = name.into();
        self
    }

    /// Sets the owned Path prefix.
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Sets the adapter name.
    pub fn with_adapter_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Adds a declared secret access mode.
    pub fn with_secret_handle(mut self, mode: SecretMode) -> Self {
        self.secret_handles.push(mode);
        self
    }

    /// Replaces the rate limit / dedup configuration.
    pub fn with_rate_limit(mut self, rate_limit: RateLimitConfig) -> Self {
        self.rate_limit = rate_limit;
        self
    }

    /// Every secret mode to declare on the manifest: explicitly configured handles plus every
    /// mode the configured sinks actually require (deduplicated, declaration order preserved).
    ///
    /// This is deliberately derived from the sinks rather than assumed, so a raw in-process
    /// credential can never be declared as an opaque handle.
    pub fn declared_secrets(&self) -> Vec<SecretMode> {
        let mut declared: Vec<SecretMode> = Vec::new();
        for mode in &self.secret_handles {
            if !declared.contains(mode) {
                declared.push(mode.clone());
            }
        }
        for sink in self.channels.values() {
            for mode in sink.required_secrets() {
                if !declared.contains(&mode) {
                    declared.push(mode);
                }
            }
        }
        declared
    }
}

impl Default for NotifyAdapterConfig {
    fn default() -> Self {
        Self::new(EgressRule::None)
    }
}

impl fmt::Debug for NotifyAdapterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let channels: BTreeMap<&str, &'static str> = self
            .channels
            .iter()
            .map(|(name, sink)| (name.as_str(), sink.kind()))
            .collect();
        f.debug_struct("NotifyAdapterConfig")
            .field("adapter_name", &self.adapter_name)
            .field("owned_prefix", &self.owned_prefix)
            .field("default_channel", &self.default_channel)
            .field("channels", &channels)
            .field("egress_rule", &self.egress_rule)
            .field(
                "secret_handles",
                &format!("{} declared (values redacted)", self.secret_handles.len()),
            )
            .field("rate_limit", &self.rate_limit)
            .finish()
    }
}

/// Builder for the Notification Adapter.
pub struct NotifyAdapter {
    config: NotifyAdapterConfig,
}

impl NotifyAdapter {
    /// Creates a builder from a validated configuration blueprint.
    pub fn new(config: NotifyAdapterConfig) -> Self {
        Self { config }
    }

    /// Returns the configuration blueprint.
    pub fn config(&self) -> &NotifyAdapterConfig {
        &self.config
    }

    /// Builds the runnable [`AdapterApp`].
    pub fn build(&self) -> SdkResult<Arc<AdapterApp>> {
        let cfg = &self.config;
        let prefix = normalize_prefix(&cfg.owned_prefix);
        Path::new(&prefix)?;
        validate_channel_name(&cfg.default_channel)?;

        let max_channels = cfg.rate_limit.max_channels.max(1);
        if cfg.channels.len() > max_channels {
            return Err(SdkError::Protocol(format!(
                "configured {} channels, exceeding the bounded maximum of {max_channels}",
                cfg.channels.len()
            )));
        }
        if !cfg.channels.contains_key(&cfg.default_channel) {
            return Err(SdkError::Protocol(format!(
                "default channel '{}' has no configured sink",
                cfg.default_channel
            )));
        }
        for name in cfg.channels.keys() {
            validate_channel_name(name)?;
            Path::new(join_path(&prefix, &format!("channels/{name}")))?;
        }

        // C3: the manifest must never be wider than what a configured sink would actually do.
        validate_sink_egress(cfg)?;

        let send_path = join_path(&prefix, "send");
        Path::new(&send_path)?;

        let mut builder = AdapterApp::builder(cfg.adapter_name.as_str(), prefix.as_str())?
            .version(env!("CARGO_PKG_VERSION"))
            .egress(cfg.egress_rule.clone())
            .bidirectional_typed_schema::<NotifySendRequest>()
            .emit_typed_schema::<NotifyDelivery>();

        // Internet-capable delivery is external-untrusted input in both directions.
        if matches!(cfg.egress_rule, EgressRule::HostPattern { .. }) {
            builder = builder.principal_kind(PrincipalKind::ExternalUntrusted);
        }

        for mode in cfg.declared_secrets() {
            builder = match mode {
                SecretMode::OpaqueHandle { handle } => builder.secret_opaque(handle),
                SecretMode::DirectLocalOnly { handle } => builder.secret_direct_local(handle),
            };
        }

        builder = builder.mount_thing(
            &send_path,
            vec![notify_delivery()],
            vec![notify_send_request()],
        )?;
        for name in cfg.channels.keys() {
            builder = builder.mount_thing(
                join_path(&prefix, &format!("channels/{name}")),
                vec![notify_delivery()],
                vec![notify_send_request()],
            )?;
        }

        let state = HandlerState {
            channels: Arc::new(cfg.channels.clone()),
            limiter: Arc::new(RateLimiter::new(cfg.rate_limit.clone())),
            default_channel: cfg.default_channel.clone(),
            prefix,
        };
        let glob = if state.prefix == "/" {
            "/**".to_string()
        } else {
            format!("{}/**", state.prefix)
        };

        builder = builder.on_request_typed::<NotifySendRequest, _, _>(
            glob,
            move |req: RequestContext, send: NotifySendRequest| {
                let state = state.clone();
                async move { dispatch_notification(&req, send, &state).await }
            },
        )?;

        Ok(Arc::new(builder.build()?))
    }
}

/// Convenience constructor: builds the Notification Adapter directly from a configuration.
pub fn build_notify_adapter(config: NotifyAdapterConfig) -> SdkResult<Arc<AdapterApp>> {
    NotifyAdapter::new(config).build()
}

/// Rejects any configuration whose sinks could exceed the declared egress rule.
///
/// Three ways a configuration can lie about its egress, all refused:
/// 1. a network sink is registered while the Adapter declares [`EgressRule::None`];
/// 2. a sink's own policy is not a subset of the declared rule (it is wider);
/// 3. a sink's own policy is disjoint from the declared rule (it can never deliver).
fn validate_sink_egress(cfg: &NotifyAdapterConfig) -> SdkResult<()> {
    for (name, sink) in &cfg.channels {
        let Some(policy) = sink.egress_policy() else {
            // Non-network sink (e.g. the mock sink): no manifest implication.
            continue;
        };
        if matches!(policy.rule, EgressRule::None) {
            return Err(SdkError::EgressDenied(format!(
                "channel '{name}' is a network sink but declares EgressRule::None"
            )));
        }
        if matches!(cfg.egress_rule, EgressRule::None) {
            return Err(SdkError::EgressDenied(format!(
                "channel '{name}' performs network egress but the adapter declares EgressRule::None"
            )));
        }
        match policy.rule.intersect(&cfg.egress_rule) {
            // The intersection equals the sink's own rule, i.e. the sink is a subset.
            Some(intersection) if intersection == policy.rule => {}
            Some(_) => {
                return Err(SdkError::EgressDenied(format!(
                    "channel '{name}' requests wider egress than the adapter declares"
                )))
            }
            None => {
                return Err(SdkError::EgressDenied(format!(
                    "channel '{name}' egress is disjoint from the adapter's declared egress rule"
                )))
            }
        }
    }
    Ok(())
}

#[derive(Clone)]
struct HandlerState {
    channels: Arc<BTreeMap<String, Arc<dyn NotifySink>>>,
    limiter: Arc<RateLimiter>,
    default_channel: String,
    prefix: String,
}

impl HandlerState {
    /// Resolves the channel a Request is allowed to deliver on.
    ///
    /// H7: the addressed Thing always wins and a payload `channel` may only *confirm* it.
    /// Without this, a principal granted `Request` on `{prefix}/send` could reach any other
    /// channel Thing by setting `channel` in its payload.
    fn resolve_channel(&self, req: &RequestContext, send: &NotifySendRequest) -> SdkResult<String> {
        let target = match channel_from_path(req.path(), &self.prefix) {
            Some(channel) => channel,
            None => self.default_channel.clone(),
        };
        if let Some(requested) = send.channel.as_deref() {
            validate_channel_name(requested)?;
            if requested != target.as_str() {
                return Err(SdkError::handler(
                    "channel_mismatch",
                    format!(
                        "payload channel '{requested}' does not match the addressed channel '{target}'"
                    ),
                ));
            }
        }
        self.require_channel(target)
    }

    fn require_channel(&self, channel: String) -> SdkResult<String> {
        if self.channels.contains_key(&channel) {
            Ok(channel)
        } else {
            Err(SdkError::handler(
                "unknown_channel",
                format!("no sink is configured for channel '{channel}'"),
            ))
        }
    }
}

/// Turns a sink failure into `(status_code, secret-free single-line message)`.
///
/// M13: an `SdkError::HttpStatus` carries a truncated preview of the upstream body. That
/// preview is never emitted — a secret split across the 256-byte truncation boundary could
/// survive redaction — so only `upstream returned HTTP <status>` is reported.
fn describe_delivery_error(sink: &dyn NotifySink, err: &SdkError) -> (Option<u16>, String) {
    let status = match err {
        SdkError::HttpStatus { status, .. } => Some(*status),
        _ => None,
    };
    let raw = match status {
        Some(status) => format!("upstream returned HTTP {status}"),
        None => err.to_string(),
    };
    (status, strip_control_chars(&sink.sanitize_error(&raw)))
}

async fn dispatch_notification(
    req: &RequestContext,
    send: NotifySendRequest,
    state: &HandlerState,
) -> SdkResult<HandlerResponse> {
    // Every dispatchable Request must target a Thing this Adapter mounted
    // (`.../send` or `.../channels/<name>`), so delivery outcomes are attributable.
    if req.thing.is_none() {
        return Err(SdkError::handler(
            "unknown_target",
            "notify.send.request@1 must target .../send or .../channels/<name>",
        ));
    }

    let channel = state.resolve_channel(req, &send)?;
    send.validate()?;

    let sink = state
        .channels
        .get(&channel)
        .ok_or_else(|| {
            SdkError::handler(
                "unknown_channel",
                format!("no sink is configured for channel '{channel}'"),
            )
        })?
        .clone();

    let principal = req.emitter().as_str().to_string();
    let dedup_key = send.dedup_key.as_deref().map(str::to_string);

    match state
        .limiter
        .check_and_reserve(&principal, &channel, send.priority, dedup_key.as_deref())
    {
        RateLimitDecision::Deduplicated => {
            let delivery = NotifyDelivery::deduplicated(&channel, sink.kind(), send.priority);
            req.emit_typed_fact_caused_by(&delivery)?;
            tracing::debug!(
                channel = %channel,
                sink = sink.kind(),
                "notification suppressed as a duplicate within the dedup TTL"
            );
            HandlerResponse::typed(&delivery)
        }
        RateLimitDecision::RateLimited { retry_after_ms } => {
            tracing::warn!(
                channel = %channel,
                sink = sink.kind(),
                retry_after_ms,
                "notification rate limited"
            );
            Err(SdkError::handler(
                "rate_limited",
                format!(
                    "notification rate limited on channel '{channel}'; retry after {retry_after_ms} ms"
                ),
            ))
        }
        RateLimitDecision::Allowed(reservation) => match sink.send(&channel, &send).await {
            Ok(receipt) => {
                // H6: only a delivery the sink acknowledged may suppress future duplicates.
                if let Some(key) = dedup_key.as_deref() {
                    state.limiter.commit_dedup(&principal, &channel, key);
                }
                // Provider-controlled identifiers are re-sanitised so a hostile or echo-prone
                // upstream cannot smuggle a secret into an emitted Event.
                let message_id = receipt.message_id.map(|id| sink.sanitize_error(&id));
                let delivery = NotifyDelivery::success(
                    &channel,
                    sink.kind(),
                    send.priority,
                    receipt.status_code,
                    message_id,
                );
                // M12: the delivery already happened; a bookkeeping failure must not turn it
                // into an error that makes the caller send the notification twice.
                if let Err(err) = req.emit_typed_fact_caused_by(&delivery) {
                    tracing::warn!(
                        channel = %channel,
                        sink = sink.kind(),
                        error = %err,
                        "notification delivered but notify.delivery@1 fact emission failed"
                    );
                }
                HandlerResponse::typed(&delivery)
            }
            Err(err) => {
                // The token was never spent on a real delivery: give it back so a retry is not
                // rate limited by an upstream outage.
                state.limiter.refund(reservation);
                let (status_code, sanitized) = describe_delivery_error(&*sink, &err);
                let delivery = NotifyDelivery::failure(
                    &channel,
                    sink.kind(),
                    send.priority,
                    status_code,
                    sanitized.clone(),
                );
                req.emit_typed_fact_caused_by(&delivery)?;
                tracing::warn!(
                    channel = %channel,
                    sink = sink.kind(),
                    status_code = status_code.unwrap_or(0),
                    error = %sanitized,
                    "notification delivery failed"
                );
                Err(SdkError::handler("delivery_failed", sanitized))
            }
        },
    }
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn join_path(prefix: &str, suffix: &str) -> String {
    if prefix == "/" {
        format!("/{suffix}")
    } else {
        format!("{prefix}/{suffix}")
    }
}

fn channel_from_path(path: &Path, prefix: &str) -> Option<String> {
    let raw = path.as_str();
    let rest = if prefix == "/" {
        raw.strip_prefix('/')?
    } else {
        raw.strip_prefix(prefix)?.strip_prefix('/')?
    };
    let mut segments = rest.split('/');
    if segments.next() != Some("channels") {
        return None;
    }
    let name = segments.next()?;
    if name.is_empty() || segments.next().is_some() {
        return None;
    }
    Some(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_client() -> totem_adapter_sdk::HttpClient {
        totem_adapter_sdk::HttpClient::new(totem_adapter_sdk::HttpClientConfig::new(
            totem_adapter_sdk::EgressPolicy::local_only(["127.0.0.1/32"]),
        ))
        .expect("client builds")
    }

    #[test]
    fn path_routing_prefers_the_channel_thing() {
        let alerts = Path::new("/notify/channels/alerts").expect("valid path");
        assert_eq!(
            channel_from_path(&alerts, "/notify").as_deref(),
            Some("alerts")
        );

        let send = Path::new("/notify/send").expect("valid path");
        assert!(channel_from_path(&send, "/notify").is_none());

        let deep = Path::new("/notify/channels/alerts/extra").expect("valid path");
        assert!(channel_from_path(&deep, "/notify").is_none());

        let outside = Path::new("/other/send").expect("valid path");
        assert!(channel_from_path(&outside, "/notify").is_none());
    }

    #[test]
    fn prefix_joining_handles_root() {
        assert_eq!(normalize_prefix("/notify/"), "/notify");
        assert_eq!(normalize_prefix("/"), "/");
        assert_eq!(join_path("/notify", "send"), "/notify/send");
        assert_eq!(join_path("/", "send"), "/send");
    }

    #[test]
    fn debug_redacts_declared_secret_handles() {
        let config = NotifyAdapterConfig::new(EgressRule::HostPattern {
            hosts: vec!["ntfy.example.invalid".to_string()],
        })
        .with_secret_handle(SecretMode::OpaqueHandle {
            handle: "secret://notify_ntfy_token".to_string(),
        });
        let debug = format!("{config:?}");
        assert!(!debug.contains("secret://notify_ntfy_token"));
        assert!(debug.contains("values redacted"));
    }

    #[test]
    fn declared_secrets_follow_the_configured_sinks_honestly() {
        let opaque = Arc::new(
            NtfySink::with_opaque_handle(
                "https://ntfy.example.invalid",
                "totem",
                "secret://notify_ntfy",
                totem_adapter_sdk::HttpClient::new(totem_adapter_sdk::HttpClientConfig::new(
                    totem_adapter_sdk::EgressPolicy::hosts(["ntfy.example.invalid"]),
                ))
                .expect("client builds"),
            )
            .expect("sink builds"),
        );
        let direct = Arc::new(
            NtfySink::with_direct_token(
                "http://127.0.0.1:8080",
                "totem",
                "raw-token",
                local_client(),
            )
            .expect("sink builds"),
        );

        let config = NotifyAdapterConfig::new(EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string()],
        })
        .with_channel("remote", opaque)
        .expect("channel name is valid")
        .with_channel("local", direct)
        .expect("channel name is valid");

        let declared = config.declared_secrets();
        assert!(declared.contains(&SecretMode::OpaqueHandle {
            handle: "secret://notify_ntfy".to_string()
        }));
        assert!(
            declared.contains(&SecretMode::DirectLocalOnly {
                handle: format!("{DIRECT_LOCAL_HANDLE}/ntfy")
            }),
            "a raw in-process token must never be declared as an opaque handle"
        );
        // Duplicate declarations are collapsed, and nothing raw is ever placed in a manifest.
        let direct_entries = declared
            .iter()
            .filter(|mode| matches!(mode, SecretMode::DirectLocalOnly { .. }))
            .count();
        assert_eq!(direct_entries, 1);
        assert!(!format!("{declared:?}").contains("raw-token"));
    }

    #[test]
    fn http_status_failures_never_echo_the_upstream_body() {
        let sink = MockSink::new(1);
        let err = SdkError::HttpStatus {
            status: 502,
            detail: "upstream leaked a partial token sk_live_51H".to_string(),
        };
        let (status, message) = describe_delivery_error(&sink, &err);
        assert_eq!(status, Some(502));
        assert_eq!(message, "upstream returned HTTP 502");
        assert!(!message.contains("sk_live"));

        let err = SdkError::HttpTransport("connect failed\r\nX-Injected: 1\u{0}".to_string());
        let (status, message) = describe_delivery_error(&sink, &err);
        assert_eq!(status, None);
        assert!(!message.chars().any(char::is_control));
        assert!(message.contains("connect failed"));
    }

    #[test]
    fn egress_validation_rejects_none_and_wider_policies() {
        let network = || -> Arc<dyn NotifySink> {
            Arc::new(
                NtfySink::with_opaque_handle(
                    "https://ntfy.example.invalid",
                    "totem",
                    "secret://notify_ntfy",
                    totem_adapter_sdk::HttpClient::new(totem_adapter_sdk::HttpClientConfig::new(
                        totem_adapter_sdk::EgressPolicy::hosts(["ntfy.example.invalid"]),
                    ))
                    .expect("client builds"),
                )
                .expect("sink builds"),
            )
        };

        let none_egress = NotifyAdapterConfig::new(EgressRule::None)
            .with_channel("default", network())
            .expect("channel name is valid");
        assert!(matches!(
            NotifyAdapter::new(none_egress).build(),
            Err(SdkError::EgressDenied(_))
        ));

        let narrower = NotifyAdapterConfig::new(EgressRule::HostPattern {
            hosts: vec!["ntfy.example.invalid".to_string()],
        })
        .with_channel("default", network())
        .expect("channel name is valid");
        assert!(NotifyAdapter::new(narrower).build().is_ok());

        let wider = NotifyAdapterConfig::new(EgressRule::HostPattern {
            hosts: vec!["other.example.invalid".to_string()],
        })
        .with_channel("default", network())
        .expect("channel name is valid");
        assert!(matches!(
            NotifyAdapter::new(wider).build(),
            Err(SdkError::EgressDenied(_))
        ));
    }
}
